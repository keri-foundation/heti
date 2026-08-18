"""What a person types, and where it goes.

The dispatcher is thin on purpose. Every command resolves its arguments, asks the library
exactly one question, and hands the answer to the console; nothing in this module decides
anything about evidence. Errors leave through one door: every failure — the library's own
refusals and the handful this layer mints — is a ``BakoboError``, rendered by
:func:`heti.tui.errors.render_error` onto the error stream, and the returned status says
whether the command answered (0) or could not (2).

Aliases are matched with COIA query normalization (``heti.coia.normalize_query``), so
``use 9 Marta as Founder at Acme`` finds ``9-marta-as-founder-at-acme``; a party is named
by its alias or by its full identifier, never by a truncated one (docs/tui-design.md §4).

Every field a screen shows that somebody outside this lockbox wrote — a schema's title and
description, an ACDC's attributes, an address, an alias — is read through ``safe``
(:mod:`heti.tui.safe`), which is what keeps it text rather than an instruction to the
terminal. ``tests/tui/test_untrusted.py`` fails if a screen stops doing it.
"""

from __future__ import annotations

import asyncio
import json
import os
import shlex
from collections.abc import Callable

from heti.anchored import produce
from heti.anchored.produce import errors as produce_errors
from heti.anchored.produce import pending as produce_pending
from heti.coia import matches_alias, normalize, normalize_query
from heti.errors import BakoboError
from heti.tui import errors
from heti.tui.pill import paint, render_pill, render_whois
from heti.tui.register import reword
from heti.tui.safe import safe, safe_all
from heti.tui.session import Session
from heti.tui.style import Style
from heti.tui import wizard

__all__ = ["COMMANDS", "completions", "help_text", "run_line"]

_SURFACE: tuple[tuple[str, str], ...] = (
    ("help", "Show every command and what it does."),
    ("open <path>", "Open the lockbox at <path>; I ask for its passcode."),
    ("create <path>", "Create a new lockbox at <path>; I ask for a passcode."),
    ("use <alias>", "Act as the identifier <alias> names from now on."),
    ("identifiers", "List your own identifiers — the capacities you can act in."),
    ("contacts", "List your contacts — every identifier an OOBI resolution has established."),
    ("whois <alias-or-identifier-prefix>", "Show one entry whole: alias, kind, full identifier, OOBIs."),
    ("find <text>", "Search your contacts and identifiers by alias or by prefix."),
    ("status <alias>", "Summarize what an identifier's key state establishes."),
    ("kel <alias> [--full]", "List an identifier's key events, one line each."),
    ("rename <alias-or-identifier> <new-alias>", "Change your local alias; the identifier it names is untouched."),
    ("resolve <url> [--alias <text>]", "Resolve somebody's OOBI into your contacts."),
    ("confirm <alias>", "Record that you checked who is behind a contact, over a trusted channel."),
    ("refresh <alias>", "Fetch a contact's key history again and take up what it establishes."),
    ("schemas [--known|--pointed]", "List the schemas this lockbox holds, and the ones it "
                                    "has only been pointed at."),
    ("schema <said-or-prefix>", "Show one schema whole: what it says it is, and what issuing "
                               "under it would ask for."),
    ("learn <file-or-url-or-said>", "Learn a schema — from a file, from an address, or from a "
                                    "pointer this lockbox already holds."),
    ("registries", "List the registries you can issue credentials in."),
    ("registry create [--alias <text>]", "Make a registry for the identifier you are acting "
                                        "as; credentials you issue live in it."),
    ("issue <schema> [--registry <r>] [--to <alias>]", "Issue a credential under a schema "
                                                       "this lockbox holds; I ask for each "
                                                       "field it declares."),
    ("grant <said> --to <alias> <file>", "Write a credential into a file for somebody to "
                                        "take up; --force writes over."),
    ("admit <grant-file> [--receipt <f>]", "Take up a credential somebody granted you, and "
                                          "say what it establishes."),
    ("spurn <grant-file> [--receipt <f>]", "Refuse a credential somebody granted you, without "
                                          "judging it."),
    ("revoke <said> [--registry <r>]", "Revoke a credential you issued; the holder is not "
                                       "told."),
    ("credentials [--held|--issued]", "List the credentials the identifier you are acting as "
                                      "keeps."),
    ("credential <said-or-prefix>", "Show one credential whole, and check where it stands "
                                    "right now."),
    ("forget <said>", "Stop keeping a credential here; I ask you to type a word. Forgetting "
                      "is not revoking."),
    ("witness <url>", "Learn where a witness lives, so you can designate it by name."),
    ("mint [flags]", "Create an identifier of your own: --alias <text>, --witness "
                     "<alias-or-identifier> (once per witness), --toad <n>, --delegator "
                     "<alias-or-identifier>, --do-not-delegate."),
    ("publish <alias>", "Finish the witness receipts an identifier's latest key event is owed."),
    ("rotate <alias> [flags]", "Rotate an identifier's keys: --cut <alias-or-identifier>, "
                              "--add <alias-or-identifier>, --toad <n>. Saying nothing about "
                              "witnesses keeps them as they were."),
    ("abandon <alias>", "Give up an identifier's future for good; I ask you to type a word."),
    ("delegation request <alias> <file>", "Write the request your delegator approves; --force "
                                         "writes over a file that is already there."),
    ("delegation approve <in-file> <out-file>", "Approve somebody's request as the identifier "
                                               "you are acting as; --force writes over."),
    ("delegation accept <alias> <file>", "Take up the approval your delegator handed back, so "
                                        "the identifier can act."),
    ("multisig propose <alias> <file>", "Propose a multisig identifier: --member "
                                       "<alias-or-identifier> (once per member, you "
                                       "included), --threshold <n-or-weights>, "
                                       "--next-threshold <n-or-weights>, --witness "
                                       "<alias-or-identifier>, --toad <n>, --delegator "
                                       "<alias-or-identifier>, --force writes over."),
    ("multisig review <file>", "Read a proposal whole before you sign it: its members, its "
                              "thresholds, and whether anything has moved since."),
    ("multisig join <in-file> <out-file>", "Sign a proposal as the identifier you are acting "
                                          "as; --force writes over."),
    ("multisig assemble <alias> <in-file> <signature-file>...", "Fold the members' signatures "
                                                               "in, and say what is still "
                                                               "owed. Assembling again is how "
                                                               "you resume."),
    ("pending", "List what is in flight here, and whether the next move is yours."),
    ("backup <path>", "Write this lockbox to one encrypted file; --secret keys it with "
                      "something other than your passcode, --force writes over."),
    ("restore <archive> <path>", "Build a lockbox at <path> out of a backup, and say what it "
                                 "could not carry."),
    ("quit | exit", "Leave heti."),
)
"""Each command as a person would discover it: its shape, and one sentence of what it does."""


def help_text() -> str:
    """The whole command surface, aligned — the screen ``help`` prints."""
    width = max(len(usage) for usage, _ in _SURFACE)
    lines = ["The commands I know:", ""]
    lines += [f"  {usage.ljust(width)}  {summary}" for usage, summary in _SURFACE]
    return "\n".join(lines) + "\n"


def completions() -> dict:
    """The verb tree a completer offers: every command, and the two multi-ceremony verbs.

    Built from the dispatch tables rather than written out again, so a command that exists
    is a command that completes, and a ceremony cannot be added without becoming offerable.
    """
    return dict.fromkeys(COMMANDS) | {
        "delegation": dict.fromkeys(_DELEGATION),
        "multisig": dict.fromkeys(_MULTISIG),
        "registry": dict.fromkeys(_REGISTRY),
    }


def run_line(line: str, session: Session) -> int:
    """One typed line. 0 if it answered, 2 if it could not; a blank line is nothing at all."""
    console = session.console
    try:
        try:
            words = shlex.split(line)
        except ValueError as failure:
            raise errors.COMMAND_MALFORMED(cause=str(failure)) from failure
        if not words:
            return 0
        verb, arguments = words[0], words[1:]
        if verb not in COMMANDS:
            raise errors.UNKNOWN_COMMAND(verb=verb)
        return COMMANDS[verb](arguments, session)
    except BakoboError as error:
        console.err.write(errors.render_error(error, console.style))
        return 2


# --- the commands -------------------------------------------------------------


def help_command(arguments: list[str], session: Session) -> int:
    _no_arguments(arguments, "help")
    session.console.out.write(help_text())
    return 0


def quit_command(arguments: list[str], session: Session) -> int:
    """End the sitting. Silent, because leaving is not an answer to anything."""
    _no_arguments(arguments, "quit")
    session.done = True
    return 0


def open_command(arguments: list[str], session: Session) -> int:
    """Open a lockbox by passcode. The library's refusals pass through with their codes."""
    path = _one_argument(arguments, "open <path>")
    passcode = session.console.ask_secret("Passcode: ")
    box = produce.Lockbox.open(path=path, passcode=passcode)
    _adopt(session, box)
    session.console.out.write(f"Opened the lockbox at {safe(box.path)}.\n")
    # Entry into the lockbox is the moment @3k0l2kdk is about: a person opening a wallet
    # wants to know who they are blocking, and a queue nobody looks at is the `kli` failure
    # this replaces. `create` is deliberately not here — a lockbox made a moment ago has
    # nothing in flight, so the line could only ever be silent.
    _in_flight(session)
    return 0


def create_command(arguments: list[str], session: Session) -> int:
    path = _one_argument(arguments, "create <path>")
    passcode = session.console.ask_secret("Passcode: ")
    box = produce.Lockbox.create(path=path, passcode=passcode)
    _adopt(session, box)
    session.console.out.write(f"Created a new lockbox at {safe(box.path)}.\n")
    return 0


def use_command(arguments: list[str], session: Session) -> int:
    """Choose the capacity in which acts are performed, and echo it.

    The arguments are joined before matching, because an alias is remembered as a person
    and a role rather than a token — ``use 9 Marta as Founder at Acme`` is the natural
    spelling, and COIA's query normalization is exactly the rule for reading it.
    """
    if not arguments:
        raise errors.COMMAND_MALFORMED(
            cause="the shape is `use <alias>`, and no alias was given"
        )
    query = " ".join(arguments)
    box = _open_lockbox(session)
    sought = {query, normalize_query(query)}
    matches = [facet for facet in box.facets() if facet.alias in sought]
    if not matches:
        raise produce_errors.NO_SUCH_FACET(addressed=f"under the alias {query}")
    if len(matches) > 1:
        raise produce_errors.AMBIGUOUS_ALIAS(count=len(matches), alias=query)
    facet = matches[0]
    if not isinstance(facet, produce.OwnFacet):
        raise errors.FACET_NOT_MINE(alias=query)
    session.active = facet
    session.console.out.write(f"Acting as {session.acting()}.\n")
    return 0


def identifiers_command(arguments: list[str], session: Session) -> int:
    """List the identifiers whose keys this lockbox holds — the capacities `use` adopts.

    The user-facing word for an own facet is *identifier* (the theory word never reaches
    a screen). Own entries only, and no flags: everything OOBI resolution has reached —
    other parties, and one's own once they are reachable — is `contacts`. Alias first,
    the full identifier when there is no alias, pill second; the name column is padded
    before anything is painted, and an identifier is only ever shown whole.

    The kind column is @7eqlgph8's own requirement rather than decoration: a multisig
    identifier *appears among my own identifiers, marked*, because it is one of mine that I
    happen to share rather than a separate thing I participate in. It says how many others
    hold it, so "multisig" is never left to be interpreted as shared key material — each
    member signs with keys of their own, and the threshold is what decides.
    """
    _no_arguments(arguments, "identifiers")
    box = _open_lockbox(session)
    chosen = [facet for facet in box.facets() if isinstance(facet, produce.OwnFacet)]
    if not chosen:
        session.console.out.write("This lockbox holds none of your own identifiers.\n")
        return 0
    _listing(session.console, [
        (_name(facet), render_pill(facet.aid), _held(facet)) for facet in chosen
    ])
    return 0


def _held(facet) -> str:
    """Who holds an identifier of one's own: this party alone, or several members."""
    if not isinstance(facet, produce.GroupFacet):
        return "yours alone"
    others = len(facet.members) - 1
    return f"multisig with {others} other" + ("" if others == 1 else "s")


def contacts_command(arguments: list[str], session: Session) -> int:
    """List every identifier an OOBI resolution has established — the contacts.

    Another party's entry is a contact by construction: resolving is what created it. An
    own identifier joins once it has resolvable OOBIs, and is marked as one's own; the
    others carry their confirmed state, because color never carries a meaning alone. An
    own identifier with no OOBIs yet appears under `identifiers` and not here. Padding
    happens before painting, and an identifier is only ever shown whole.
    """
    _no_arguments(arguments, "contacts")
    box = _open_lockbox(session)
    chosen = [
        facet for facet in box.facets()
        if not isinstance(facet, produce.OwnFacet) or facet.oobis
    ]
    if not chosen:
        session.console.out.write("This lockbox holds no contacts.\n")
        return 0
    _listing(session.console, [
        (_name(facet), render_pill(facet.aid), _mark(facet)) for facet in chosen
    ])
    return 0


# --- contacts (V1a) -----------------------------------------------------------
#
# rename, resolve, confirm and refresh are acts of the LOCKBOX — edits to its
# contacts — not exercises of a facet capacity, so none of them echoes an acting facet:
# there is no capacity in play to keep on screen (docs/tui-design.md §3).


def whois_command(arguments: list[str], session: Session) -> int:
    """The single expand affordance (docs/tui-design.md §4): the full value, on demand."""
    query = _query(arguments, "whois <alias-or-identifier-prefix>")
    box = _open_lockbox(session)
    facet = _locate(box, query)
    session.console.out.write(_whois_screen(facet, session.console.style))
    return 0


def find_command(arguments: list[str], session: Session) -> int:
    """Search: aliases compared the way COIA says, identifiers and SAIDs by prefix.

    A search lists and never selects — several matches are a table, and zero matches are
    a plain sentence rather than a guess at what was meant. `whois` is where one entry
    expands, and `schema` is where the other kind does.

    Schemas are searched alongside the parties, because a value on the clipboard does not
    say which kind of thing it names, and a person should not have to know before they can
    look it up. The kind column is what keeps the two apart on screen, so the widening
    costs nothing in legibility — and a schema's own title is matched the way an alias is,
    since it is the only word it goes by.
    """
    if not arguments:
        raise errors.COMMAND_MALFORMED(
            cause="the shape is `find <text>`, and no text was given"
        )
    query = " ".join(arguments)
    box = _open_lockbox(session)
    needle = normalize_query(query)
    rows = [
        (_name(facet),
         render_pill(facet.aid),
         "own" if isinstance(facet, produce.OwnFacet) else "other")
        for facet in box.facets()
        if facet.aid.startswith(query) or _answers(facet.alias, query, needle)
    ]
    rows += [
        (_schema_name(entry), render_pill(entry.said), "schema")
        for entry in box.schemas()
        if entry.said.startswith(query) or _answers(entry.title, query, needle)
    ]
    if not rows:
        session.console.out.write(f"Nothing in this lockbox answers to {safe(query)}.\n")
        return 0

    _listing(session.console, rows)
    return 0


def _answers(text: str | None, query: str, needle: str) -> bool:
    """Whether one piece of remembered text answers to what was typed.

    Literally first, so a search for what is on screen finds it, and then under COIA's
    query normalization, so ``9 Marta as Founder`` finds ``9-marta-as-founder``. Nothing
    answers to an empty normalization, which is what a query of punctuation alone leaves.
    """
    return text is not None and (
        query in text or bool(needle) and needle in normalize_query(text)
    )


def status_command(arguments: list[str], session: Session) -> int:
    """One facet's key state, summarized — counts and flags, nothing re-judged."""
    query = _query(arguments, "status <alias>")
    box = _open_lockbox(session)
    facet = _locate(box, query)
    state = facet.key_state
    style = session.console.style
    lines = [
        f"{_name(facet)} — {_kind(facet)}.",
        f"Sequence number: {state.sn}",
        f"Signing keys: {len(state.keys)}, threshold {state.threshold}",
        f"Witnesses: {len(state.witnesses)}, threshold {state.witness_threshold}",
    ]
    if state.delegator is None:
        lines.append("Delegator: none.")
    else:
        # A delegator is a party, so its identifier is never truncated and gets its own
        # line, the same rule the whois screen follows (docs/tui-design.md §4).
        lines.append(style.label("Delegator, in full:"))
        lines.append(state.delegator)
    lines.append(f"Abandoned: {'yes' if state.abandoned else 'no'}.")
    if isinstance(facet, produce.OwnFacet):
        lines.append(f"Approved: {'yes' if facet.approved else 'no'}.")
    session.console.out.write("\n".join(lines) + "\n")
    return 0


_SAID_FRONT = 12
"""How much of an event's SAID the kel listing keeps. Event SAIDs are digests naming
events, never parties, so narrowing them for legibility is permitted where an AID's never
would be (utina's @clsaid rule; docs/tui-design.md §4) — and `--full` prints them whole."""


def kel_command(arguments: list[str], session: Session) -> int:
    full = False
    if arguments and arguments[-1] == "--full":
        full, arguments = True, arguments[:-1]
    query = _query(arguments, "kel <alias> [--full]")
    box = _open_lockbox(session)
    facet = _locate(box, query)
    listed = facet.events()
    if not listed:
        session.console.out.write(f"No key events are on record for {_name(facet)}.\n")
        return 0
    width = len(str(listed[-1].sn))
    lines = [f"The key history of {_name(facet)}:"]
    for event in listed:
        said = event.said if full else event.said[:_SAID_FRONT] + "…"
        lines.append(f"{str(event.sn).rjust(width)}  {event.ilk}  {said}")
    session.console.out.write("\n".join(lines) + "\n")
    return 0


def rename_command(arguments: list[str], session: Session) -> int:
    """Change a local nickname. No confirmation dialog, deliberately: a rename is free,
    local, and has no protocol consequence at all — friction belongs on acts that assert
    something, and this one asserts nothing."""
    if len(arguments) != 2:
        raise errors.COMMAND_MALFORMED(
            cause="the shape is `rename <alias-or-identifier> <new-alias>` — quote an "
                  "alias that has spaces in it"
        )
    sought, wanted = arguments
    box = _open_lockbox(session)
    facet = _locate(box, sought)
    before = _name(facet)
    facet.rename(alias=wanted)
    session.console.out.write(f"Renamed {before} to {safe(wanted)}.\n")
    if not matches_alias(wanted):
        # A hint and never an error: heti aliases are free strings, and COIA is the
        # convention they may follow. Nothing is suggested when nothing survives
        # normalization — an empty suggestion would help nobody.
        suggestion = normalize(wanted)
        if suggestion:
            session.console.out.write(
                f"Spelled the way COIA would, that alias is {safe(suggestion)} — a "
                f"convention, not a requirement.\n"
            )
    return 0


def resolve_command(arguments: list[str], session: Session) -> int:
    """Resolve somebody's OOBI into this lockbox's contacts, and show what arrived.

    The entry starts unconfirmed and the screen says so plainly: a resolution proves key
    state and an endpoint designation, and nothing about who holds the keys.
    """
    alias = None
    if len(arguments) == 3 and arguments[1] == "--alias":
        arguments, alias = arguments[:1], arguments[2]
    if len(arguments) != 1:
        raise errors.COMMAND_MALFORMED(
            cause="the shape is `resolve <url> [--alias <text>]`"
        )
    box = _open_lockbox(session)
    try:
        facet = _finish(box.add_other(oobi=arguments[0], alias=alias))
    except TypeError as failure:
        # The library refuses a non-OOBI URL through its contract door, a TypeError,
        # because its caller is a programmer. This dispatcher's caller is a person
        # typing, so the same refusal leaves through the person-facing door instead.
        raise errors.COMMAND_MALFORMED(cause=str(failure)) from failure
    session.console.out.write(_whois_screen(facet, session.console.style))
    session.console.out.write(
        "Resolving proves nothing about who is behind an identifier, so this entry "
        "starts unconfirmed; `confirm` records that a human checked.\n"
    )
    return 0


def confirm_command(arguments: list[str], session: Session) -> int:
    """The ceremony that clears COIA's `0-` doubt (docs/tui-design.md §4, condition 2).

    A full-value comparison over an out-of-band channel, closed by typing the word
    `confirmed` — deliberate friction, because y/n is what people answer without reading.
    Piped standard input may supply the word; nothing supplies it by default.
    """
    query = _query(arguments, "confirm <alias>")
    box = _open_lockbox(session)
    facet = _locate(box, query)
    if not isinstance(facet, produce.OtherFacet):
        raise errors.FACET_NOT_THEIRS(
            alias=query,
            why="the question of who is behind it never arises for an identifier whose "
                "keys you hold",
        )
    console = session.console
    console.out.write(
        "Confirming records that you yourself checked who is behind this identifier, "
        "over a channel you trust — a video call, or in person.\n"
        "Compare the full value below with what the other party shows you: the whole "
        "value, never a piece of it.\n"
        f"{facet.aid}\n"
    )
    try:
        word = console.ask("Type the word confirmed to record it: ")
    except EOFError as failure:
        raise errors.CONFIRM_DECLINED() from failure
    if word != "confirmed":
        raise errors.CONFIRM_DECLINED()
    facet.confirm()
    console.out.write(f"Confirmed: {_name(facet)} is now marked as checked by you.\n")
    return 0


def refresh_command(arguments: list[str], session: Session) -> int:
    query = _query(arguments, "refresh <alias>")
    box = _open_lockbox(session)
    facet = _locate(box, query)
    if not isinstance(facet, produce.OtherFacet):
        raise errors.FACET_NOT_THEIRS(
            alias=query,
            why="its key history is written here by your own acts, so there is nothing "
                "to fetch",
        )
    before = facet.key_state.sn
    after = _finish(facet.refresh()).sn
    moved = (f"sequence number {before} → {after}" if after != before
             else f"sequence number unchanged at {after}")
    session.console.out.write(
        f"Refreshed {_name(facet)}: {moved}.\n"
        "A refresh never changes whether the entry is confirmed: that records who is "
        "behind the identifier, not where it lives.\n"
    )
    return 0


# --- schemas (V2) -------------------------------------------------------------
#
# A schema is KNOWN when its bytes are here and POINTED AT when this lockbox holds an
# address for a SAID nobody has fetched, and there is no third state (`this.i` @7xfg5kqq).
# None of these three verbs is performed in a capacity — a schema belongs to no identifier
# and issuing under one is a separate act — so none echoes an acting identifier.
#
# The register here is the user's: a schema's identifier is a SAID, which is a legitimate
# word on a screen because it names an artifact rather than a party. It is printed whole,
# for the same reason an identifier is: a truncated name of a thing the store distinguishes
# byte-exactly would invite a judgment the eye cannot make (docs/tui-design.md §4).


_FOUND_NONE = {
    (False, False): "no schemas",
    (True, False): "no schemas it has fetched",
    (False, True): "no schemas it has only been pointed at",
}
"""What an empty listing says, per filter — so a filter that finds nothing says which
question it asked, rather than implying the lockbox holds nothing at all."""


def schemas_command(arguments: list[str], session: Session) -> int:
    """List every schema this lockbox knows about, in either state, with the state as a word.

    The two flags are the two halves and are never both given: asking for both is asking
    for everything, which leaving them off already says, so a line naming both is refused
    rather than quietly read as one of them.
    """
    words, flags = _flagged(arguments, "schemas", switches=("known", "pointed"))
    if words:
        raise errors.COMMAND_MALFORMED(
            cause=f"schemas takes flags only, and {words[0]} is not one"
        )
    known, pointed = flags["known"], flags["pointed"]
    if known and pointed:
        raise errors.COMMAND_MALFORMED(
            cause="`--known` and `--pointed` ask for opposite halves, and leaving both off "
                  "already asks for all of them"
        )
    box = _open_lockbox(session)
    chosen = [entry for entry in box.schemas()
              if (entry.known and not pointed) or (not entry.known and not known)]
    if not chosen:
        session.console.out.write(f"This lockbox holds {_FOUND_NONE[known, pointed]}.\n")
        return 0
    _listing(session.console, [
        (_schema_name(entry), render_pill(entry.said), _schema_state(entry))
        for entry in chosen
    ])
    return 0


def schema_command(arguments: list[str], session: Session) -> int:
    """One schema whole — the expand affordance `whois` is for an identifier."""
    query = _query(arguments, "schema <said-or-prefix>")
    box = _open_lockbox(session)
    entry = _schema_answering(box, query)
    session.console.out.write(_schema_screen(entry, session.console.style))
    return 0


def learn_command(arguments: list[str], session: Session) -> int:
    """Learn a schema, from wherever the person has one.

    One verb rather than three, because how a schema reached somebody is an accident of how
    it was handed over and never a different act: the schema is the same artifact, its SAID
    is computed the same way, and it lands in the same immutable tier. The three forms are
    told apart without a guess — an address carries its scheme, a path names a place on this
    machine, and what is left is a SAID this lockbox was already pointed at.

    A file is read here and judged by the library; an address is fetched and its answer must
    address itself; a SAID must be one there is already an address for, since heti has
    nowhere else to look.
    """
    given = _one_argument(arguments, "learn <file-or-url-or-said>")
    box = _open_lockbox(session)
    if "://" in given:
        try:
            said = _finish(box.resolve_schema(oobi=given))
        except TypeError as failure:
            # The library's contract is with a programmer and refuses a URL it cannot fetch
            # with a TypeError; this dispatcher's caller is a person typing, so it leaves
            # through the person-facing door — `resolve` and `witness` do the same.
            raise errors.COMMAND_MALFORMED(cause=str(failure)) from failure
    elif "/" in given or given.endswith(".json") or os.path.exists(given):
        said = box.learn_schema(raw=_read_bytes(given))
    else:
        said = _finish(box.resolve_schema(said=_schema_answering(box, given).said))
    session.console.out.write(_schema_screen(box.schema(said=said), session.console.style))
    return 0


# --- credentials (V3) ----------------------------------------------------------
#
# A credential is HELD or ISSUED by an identifier and by no lockbox in general (`this.i`
# @368skmjs), so all three verbs act as the identifier `use` chose and say so on screen.
# --- the registries a credential is issued in ---------------------------------


def registries_command(arguments: list[str], session: Session) -> int:
    """The registries the acting identifier owns — the capacities `issue` acts in.

    Facet-affine like every retention screen, and for the same reason: a listing that
    ranged over identifiers would be exactly the cross-facet correlation isolation exists
    to deny (@368skmjs, @3v6pr7st). So this reads the active identifier rather than taking
    one as an argument.
    """
    _no_arguments(arguments, "registries")
    _open_lockbox(session)
    name = session.acting()
    owned = session.active.registries()
    console = session.console
    if not owned:
        console.out.write(
            f"{name} owns no registries, and a credential has to be issued in one.\n"
            f"`registry create` makes one.\n"
        )
        return 0
    console.out.write(f"The registries {name} owns:\n")
    _listing(console, [(_registry_name(registry), render_pill(registry.regid))
                       for registry in owned])
    return 0


def registry_command(arguments: list[str], session: Session) -> int:
    """The registry acts. One so far, and the shape `delegation` and `multisig` already
    established: a verb whose second word is also a verb names the acts it has rather
    than guessing at one it does not."""
    if not arguments or arguments[0] not in _REGISTRY:
        given = arguments[0] if arguments else "nothing"
        raise errors.COMMAND_MALFORMED(
            cause=f"the shape is `registry create`, and {given} is not one of its acts"
        )
    return _REGISTRY[arguments[0]](arguments[1:], session)


def _registry_create(arguments: list[str], session: Session) -> int:
    """Make a registry for the acting identifier, and show what was made.

    Performed *as* the acting identifier — the rip is anchored in that identifier's own
    KEL — so the capacity is echoed, the way every act-performing screen echoes it
    (docs/tui-design.md §3).

    An alias here is the owner's own nickname for the registry and never reaches the wire
    (`Registry.alias`), so it is a convenience for the person and not a name anybody else
    will ever see.
    """
    # The line is read before the session is consulted, the way every verb reads it: a
    # shape nobody could act on is refused whether or not a lockbox is open.
    words, flags = _flagged(arguments, "registry create", singles=("alias",))
    if words:
        raise errors.COMMAND_MALFORMED(
            cause=f"registry create takes flags only, and {words[0]} is not one"
        )
    _open_lockbox(session)
    name = session.acting()
    facet = _single_signer(session, verb="creating a registry",
                           ceremony="multisig registry create")
    registry = _finish(facet.create_registry(alias=flags.get("alias")))
    console = session.console
    console.out.write(f"{name} owns a new registry, and can issue credentials in it.\n")
    _listing(console, [(_registry_name(registry), render_pill(registry.regid))])
    return 0


def _registry_name(registry) -> str:
    """A registry's own nickname, or its whole SAID where it has none.

    One read of the alias, inside the filter, because an alias is attacker-influenced text
    whoever last typed it — the shape `Session.acting` uses for exactly this reason. A SAID
    passes through `safe` unchanged; it is base64url and carries nothing a terminal obeys.
    """
    return safe(registry.alias or registry.regid)


def issue_command(arguments: list[str], session: Session) -> int:
    """Issue a credential under a schema this lockbox holds, asking for what it declares.

    Performed *as* the acting identifier, so the capacity is echoed (docs/tui-design.md §3),
    and retained under the issued role on the way out — a TEL carries the SAID and not the
    attributes, so an issuer that kept nothing could not say what it issued (@368skmjs).

    The schema is never fetched here. Fetching is a network act with a timing signal and
    belongs to a verb a person chose to run (@7xfg5kqq); that verb is `learn`.
    """
    words, flags = _flagged(arguments, "issue", singles=("registry", "to"))
    query = _one_argument(words, "issue <schema> [--registry …] [--to <alias>]")
    box = _open_lockbox(session)
    name = session.acting()
    facet = _single_signer(session, verb="issuing a credential", ceremony="multisig issue")
    entry = _schema_answering(box, query)
    if not entry.known:
        # Pointed at is not held: the bytes have never been fetched, so nothing here can
        # say what issuing would ask for, let alone validate what was answered.
        raise produce_errors.UNKNOWN_SCHEMA(said=entry.said)
    registry = _issuing_registry(facet, name, flags.get("registry"))
    issuee = None if flags.get("to") is None else _locate(box, flags["to"]).aid
    attributes = wizard.asked(
        wizard.Ask(console=session.console, acting=facet.aid, contacts=_by_alias(box)),
        entry.shape,
    )
    if not _reviewed(session.console, name, entry, attributes):
        session.console.out.write("Nothing was issued, and nothing was written down.\n")
        return 0
    issuance = _finish(registry.issue(schema=entry.said, attributes=attributes,
                                      issuee=issuee))
    # The SAID comes from the retained entry rather than from parsing the bytes here: the
    # library derived it when it kept them, and matching on the very bytes just handed back
    # is exact where a "newest row" would be a guess about ordering.
    (kept,) = [held for held in facet.credentials(role=produce.ISSUED)
               if held.acdc == issuance.acdc]
    console = session.console
    console.out.write(
        f"{name} issued a credential under {_schema_name(entry)}, and keeps a copy of it.\n"
    )
    console.out.write(_credential_screen(box, facet, kept, name, console.style))
    return 0


def grant_command(arguments: list[str], session: Session) -> int:
    """Hand a credential to somebody: signed bytes, in a file the caller moves.

    heti carries nothing between parties (@8ht325vx), so what this produces is an artifact
    and not a delivery — the same shape `delegation request` and `multisig propose` use.

    Always the retained bytes, never the `issuance=` door. Retention keeps the ACDC and its
    chain for what a facet issued *and* for what it holds (@368skmjs), so issuing and
    re-granting differ in which role the credential was kept under rather than in how it
    travels — one path here, and one fewer way to convey mismatched halves.
    """
    words, flags = _flagged(arguments, "grant", singles=("to",), switches=("force",))
    if len(words) != 2:
        raise errors.COMMAND_MALFORMED(
            cause="the shape is `grant <said> --to <alias> <file>`"
        )
    query, path = words
    if flags.get("to") is None:
        raise errors.COMMAND_MALFORMED(
            cause="a grant is handed to somebody, and `--to <alias>` is who"
        )
    box = _open_lockbox(session)
    name = session.acting()
    facet = _granting_facet(session, verb="a grant")
    entry = _credential_answering(facet, query)
    recipient = _locate(box, flags["to"])
    payload = facet.grant(recipient=recipient.aid, acdc=entry.acdc, tel=entry.tel)
    written = _write_bytes(path, payload, force=flags["force"])
    session.console.out.write(
        f"{name} granted a credential to {_name(recipient)}, and I wrote it to "
        f"{safe(path)} ({written} bytes).\n"
        f"heti does not move it for you: send that file however you already reach them, "
        f"and they take it up with `admit`.\n"
    )
    return 0


def admit_command(arguments: list[str], session: Session) -> int:
    """Take up a credential somebody granted, and report what admitting established.

    The order is the library's contract and the whole point: substream integrity, then the
    full `verify_acdc` judgment, then presenter-binding against the sender's *current* key
    state. A grant that fails any of it leaves nothing signed, because an admit is a
    non-repudiable receipt and heti does not receipt what it refused — so this screen never
    reaches the reporting path for bytes that were rejected, and prints nothing from them.

    Retention is the library's too, and it is narrow: what is kept is what this identifier
    *holds*, meaning it is the issuee. A credential merely presented here is admitted,
    verified and not remembered, because a log of presentations received is a correlation
    store aimed at other people (@368skmjs).
    """
    words, flags = _flagged(arguments, "admit", singles=("receipt",), switches=("force",))
    path = _one_argument(words, "admit <grant-file> [--receipt <file>]")
    box = _open_lockbox(session)
    name = session.acting()
    facet = _granting_facet(session, verb="an admit")
    result = _finish(facet.admit(grant=_read_bytes(path), recency=RECHECK_RECENCY))

    console, style = session.console, session.console.style
    lines = [f"{name} admitted a credential, and it verified."]
    if result.presenter is None:
        # @8wgrc4ld: an untargeted ACDC is an affidavit. It binds to no presenter, and the
        # verdict's shape is how admit says so — naming whoever handed over the bytes would
        # manufacture exactly the claim this case exists to withhold.
        lines.append(
            "It names no issuee, so it is an affidavit: it binds to nobody in particular, "
            "and there is no presenter to report. Whoever gave it to you is not part of "
            "what it establishes."
        )
    else:
        lines.append(f"Presented by {_party(box, result.presenter, style)}, proven against "
                     f"their key state as it is now.")
    kept = [held for held in facet.credentials(role=produce.HELD)
            if held.acdc == result.acdc]
    if kept:
        lines.append(f"{name} is its issuee, so it is kept here; `credentials --held` "
                     f"lists it.")
    else:
        lines.append(f"{name} is not its issuee, so nothing about it is kept — it was "
                     f"verified and forgotten.")
    if flags.get("receipt") is not None:
        written = _write_bytes(flags["receipt"], result.admit, force=flags["force"])
        lines.append(
            f"The signed receipt is in {safe(flags['receipt'])} ({written} bytes). It is "
            f"your non-repudiable word that you took this up; heti has no verb that reads "
            f"one back yet, so it is for the other party's records rather than yours."
        )
    console.out.write("\n".join(lines) + "\n")
    return 0


def spurn_command(arguments: list[str], session: Session) -> int:
    """Refuse a credential somebody granted, and assert nothing at all by doing it.

    Not admit's opposite — admit's *abstention*. The grant is parsed far enough to know what is
    being refused and no further: no signature is checked, nothing is gathered, no verdict is
    reached. A spurn of a forged grant and a spurn of a sound one are the same act, which is
    what lets somebody decline on their own policy without heti holding one (@3pszqp).

    So the screen's job is to stop a refusal from being read as a judgment. Saying no to a
    credential is not saying it was bad, and a person's counterparty should not be able to
    quote this as though it were.
    """
    words, flags = _flagged(arguments, "spurn", singles=("receipt",), switches=("force",))
    path = _one_argument(words, "spurn <grant-file> [--receipt <file>]")
    _open_lockbox(session)
    name = session.acting()
    facet = _granting_facet(session, verb="a spurn")
    refusal = facet.spurn(grant=_read_bytes(path))

    console = session.console
    lines = [
        f"{name} refused that credential, and said nothing else about it.",
        "A spurn is not a verdict. heti did not check its signatures, gather anybody's key "
        "history, or form any view of whether the credential is good — refusing on your own "
        "policy is the whole point, and nothing here claims the thing was invalid.",
        "Nothing about it is kept here either, which is the same answer `admit` gives for a "
        "credential you are not the issuee of.",
    ]
    if flags.get("receipt") is not None:
        written = _write_bytes(flags["receipt"], refusal, force=flags["force"])
        lines.append(
            f"The signed refusal is in {safe(flags['receipt'])} ({written} bytes) — your "
            f"non-repudiable word that you declined, for whoever offered it. heti has no verb "
            f"that reads one back yet."
        )
    console.out.write("\n".join(lines) + "\n")
    return 0


def revoke_command(arguments: list[str], session: Session) -> int:
    """Revoke a credential this identifier issued, and say who has not been told.

    Addressed by whole SAID and never through retention, deliberately: revoking is an act in a
    registry rather than a fact about this lockbox's memory, and an issuer who forgot their copy
    may still need to revoke it. Forgetting does not resurrect on revocation either (@7rq9hqn7),
    so the two stay independent, which is only true if this verb never consults the store.

    The reach it does not have is the part the screen must not leave out. Nobody conveyed the
    grown chain to the holder, so their own re-check still reads issued until somebody does —
    a screen that stayed quiet would let a person believe their counterparty had been told.
    """
    words, flags = _flagged(arguments, "revoke", singles=("registry",))
    query = _one_argument(words, "revoke <said> [--registry <alias-or-said>]")
    _open_lockbox(session)
    name = session.acting()
    facet = _single_signer(session, verb="revoking a credential",
                           ceremony="multisig revoke")
    registry = _issuing_registry(facet, name, flags.get("registry"))
    _finish(registry.revoke(said=query))

    session.console.out.write(
        f"{name} revoked that credential in {_registry_name(registry)}.\n"
        f"The registry says so from now on, so anybody who gathers it — including anyone who "
        f"has already been shown the credential — reads it as revoked when they next look.\n"
        f"The holder has NOT been told. Nobody has conveyed the grown chain to them, so their "
        f"own copy still re-checks as issued until somebody does; heti moves nothing between "
        f"parties and this act is no exception.\n"
    )
    return 0


def _granting_facet(session: Session, *, verb: str):
    """The acting identifier, refused when signing as it is not something heti can do."""
    facet = session.active
    if isinstance(facet, produce.GroupFacet):
        raise errors.GROUP_SIGNING_UNBUILT(alias=session.acting(), verb=verb)
    return facet


def _by_alias(box) -> dict:
    """Every alias this lockbox knows, to the identifier behind it — what `<@alias>` resolves.

    Built here rather than inside the wizard so that module never reaches into a lockbox and
    stays a pure function of (schema, answers), which is what makes it testable without one.
    """
    return {safe(facet.alias): facet.aid for facet in box.facets() if facet.alias}


def _reviewed(console, name: str, entry, attributes: dict) -> bool:
    """Show what is about to be committed, and ask once. Blank abandons.

    Nothing has anchored yet — `Registry.issue` validates before it writes anything — so this is
    where a wrong answer costs nothing, which is a better answer than an undo. It is the same
    role `multisig review` plays: the surface a person consents on, showing what they are
    consenting to rather than asking them to remember it.
    """
    console.out.write(f"About to issue under {_schema_name(entry)}, as {name}:\n")
    if not attributes:
        console.out.write("  (nothing — the schema declares no fields, or none were given)\n")
    for field, value in attributes.items():
        console.out.write(f"  {safe(field)}: {_shown_value(value)}\n")
    return bool(console.ask("Issue this? (blank abandons) "))


def _shown_value(value) -> str:
    """One answer as a line, however deep it went. A nested block is shown as the JSON it will
    become, because that is what is going into the credential and a person consenting to it
    should see the thing rather than a summary of it."""
    if isinstance(value, str):
        return safe(value)
    return safe(json.dumps(value, sort_keys=False))


def _issuing_registry(facet, name: str, given: str | None):
    """Which registry to issue in: the only one, or the one named, and never a guess."""
    owned = facet.registries()
    if given is None:
        if not owned:
            raise errors.NO_REGISTRY(alias=name)
        if len(owned) > 1:
            raise errors.AMBIGUOUS_REGISTRY(
                alias=name, count=len(owned),
                names=", ".join(sorted(_registry_name(registry) for registry in owned)),
            )
        return owned[0]
    sought = {given, normalize_query(given)}
    matches = [registry for registry in owned
               if registry.alias in sought or registry.regid.startswith(given)]
    if not matches:
        raise errors.NO_SUCH_REGISTRY(alias=name, given=given)
    if len(matches) > 1:
        raise errors.AMBIGUOUS_REGISTRY(
            alias=name, count=len(matches),
            names=", ".join(sorted(_registry_name(registry) for registry in matches)),
        )
    return matches[0]


def _single_signer(session: Session, *, verb: str, ceremony: str):
    """The acting identifier, refused when it is one this party cannot commit alone.

    A multisig identifier can do everything a single-signer one can and none of it by
    itself, so the act is *relocated* rather than denied, and the refusal names the
    ceremony that performs it. Deliberately not a dispatch: letting the verb quietly become
    a ceremony would hide that other people are now needed, which is the fact @2u7yextt
    ruled the screens must make visible. The refusal stands whether or not the ceremony it
    names is built yet, which is what let this land ahead of that work.
    """
    facet = session.active
    if isinstance(facet, produce.GroupFacet):
        others = len(facet.members) - 1
        raise errors.NEEDS_THE_CEREMONY(
            alias=session.acting(),
            others=f"{others} other " + ("person" if others == 1 else "people"),
            verb=verb, ceremony=ceremony,
        )
    return facet


# There is deliberately no way to type a lockbox-wide listing: one would correlate the
# faces its owner meant to keep apart (@3v6pr7st), and the library offers none either.
#
# What a screen shows is what is KEPT. Where a credential stands is never read back from
# anything: `credential` re-verifies at the moment it is asked, says when it checked, and
# reports a revocation as the answer rather than as a failure of the command.

RECHECK_RECENCY = 60.0
"""How old this surface will let its own view of an issuer's key history be, in seconds,
when it re-checks a credential.

The library requires a bound and offers no default, because only a caller's policy knows
what stale means (@3t2th0fp) — and an application is where a policy may live. A person at a
prompt cannot be asked for one mid-sentence, so this screen answers for them, and answers
tightly: a minute is long enough to survive a re-check moments after the last one and short
enough that nothing here is ever concluded from yesterday's gather."""

_KEPT_NONE = {
    (False, False): "{name} keeps no credentials.",
    (True, False): "{name} holds no credentials.",
    (False, True): "{name} has issued no credentials.",
}
"""What an empty listing says, per filter — so a filter that finds nothing says which
question it asked rather than implying the identifier keeps nothing at all."""

_KEPT_HEADING = {
    (False, False): "The credentials {name} keeps:",
    (True, False): "The credentials {name} holds:",
    (False, True): "The credentials {name} issued:",
}
"""And what a listing is headed with, which is where the acting identifier goes: these
screens are one identifier's own, and the capacity in play is always on screen (§3)."""


def credentials_command(arguments: list[str], session: Session) -> int:
    """List what the acting identifier keeps: what it holds, what it issued, or both.

    The two flags are the two roles and are never both given, exactly as `schemas` treats
    its two halves: asking for both is asking for everything, which leaving them off
    already says.

    Every row is a credential this identifier is the issuee of or issued itself. Nothing
    here says whether one is still good — that is `credential`'s question, and it is
    answered by checking rather than by remembering (@368skmjs).
    """
    words, flags = _flagged(arguments, "credentials", switches=("held", "issued"))
    if words:
        raise errors.COMMAND_MALFORMED(
            cause=f"credentials takes flags only, and {words[0]} is not one"
        )
    held, issued = flags["held"], flags["issued"]
    if held and issued:
        raise errors.COMMAND_MALFORMED(
            cause="`--held` and `--issued` ask for opposite halves, and leaving both off "
                  "already asks for all of them"
        )
    box = _open_lockbox(session)
    name = session.acting()
    kept = session.active.credentials(role=_ROLES[held, issued])
    console = session.console
    if not kept:
        console.out.write(_KEPT_NONE[held, issued].format(name=name) + "\n")
        return 0
    console.out.write(_KEPT_HEADING[held, issued].format(name=name) + "\n")
    _listing(console, [
        (_schema_name(box.schema(said=entry.schema)), render_pill(entry.said), entry.role)
        for entry in kept
    ])
    return 0


def credential_command(arguments: list[str], session: Session) -> int:
    """One credential whole, and where it stands as of a moment ago.

    The expand affordance, for credentials: the full SAID on a line of its own, the parties
    by alias and pill, and what the credential says about its subject. The standing is
    re-verified here and now — a revoked credential is reported as revoked rather than as a
    failure of the command, because the question the screen asked was answered.
    """
    query = _one_argument(arguments, "credential <said-or-prefix>")
    box = _open_lockbox(session)
    name = session.acting()
    facet = session.active
    entry = _credential_answering(facet, query)
    session.console.out.write(
        _credential_screen(box, facet, entry, name, session.console.style)
    )
    return 0


def forget_command(arguments: list[str], session: Session) -> int:
    """Drop this identifier's copy of a credential, after saying what that is and is not.

    The ceremony is `abandon`'s and `confirm`'s — the consequences in plain sentences and a
    whole word to type — with one job the others do not have: keeping two acts apart that a
    person could confuse. Forgetting is local and revokes nothing (@368skmjs), and the
    screen says so before it asks.

    A credential this identifier never kept is refused before the question, because asking
    somebody to type a word whose answer cannot matter is the part worth avoiding.
    """
    query = _one_argument(arguments, "forget <said>")
    _open_lockbox(session)
    name = session.acting()
    facet = session.active
    entry = _credential_answering(facet, query)
    console = session.console
    console.out.write(
        f"Acting as {name}.\n"
        f"Forgetting {entry.said} means this lockbox stops keeping it: the credential's own "
        "bytes and the registry evidence that came with them.\n"
        "Forgetting is not revoking. A credential you issued stays valid to everyone else "
        "until you revoke it, and revoking is an act in a registry the world can see; "
        "forgetting happens here and nowhere else.\n"
    )
    try:
        word = console.ask("Type the word forgotten to go through with it: ")
    except EOFError as failure:
        raise errors.FORGET_DECLINED() from failure
    if word != "forgotten":
        raise errors.FORGET_DECLINED()
    facet.forget(said=entry.said)
    console.out.write(f"Forgotten: {name} no longer keeps {entry.said}.\n")
    return 0


# --- the identifier lifecycle (V1b) ---
#
# `witness` and `mint` are acts of the LOCKBOX — learning an address, creating a facet —
# and neither is performed in a capacity, so neither echoes one; the V1a convention above,
# unchanged. `rotate` and `abandon` are acts of the identifier they name, and echo it.


def witness_command(arguments: list[str], session: Session) -> int:
    """Learn where a witness lives, and show which witness that turned out to be.

    An address and a designation are different things, and this is only the first: heti
    accepts an endpoint because the witness signed for it, and designating that witness is
    a separate, permanent act performed by `mint` or `rotate` (@6rhk39t8). So the screen
    ends at the identifier, printed whole on its own line the way `whois` prints one, and
    says where to name it next.
    """
    url = _one_argument(arguments, "witness <url>")
    box = _open_lockbox(session)
    try:
        aid = _finish(box.learn_witness(oobi=url))
    except TypeError as failure:
        # The same door `resolve` uses: the library's contract is with a programmer, and
        # this dispatcher's is with a person typing.
        raise errors.COMMAND_MALFORMED(cause=str(failure)) from failure
    style = session.console.style
    session.console.out.write(
        "I know where that witness lives now.\n"
        f"{style.label('Its full identifier, on a line of its own:')}\n"
        f"{aid}\n"
        "Designating it is a separate act, and a permanent one: name that identifier to "
        "`mint --witness` or `rotate --add`.\n"
    )
    return 0


def mint_command(arguments: list[str], session: Session) -> int:
    """Create an identifier of one's own, witnessed exactly as the line says.

    heti has no witness posture of its own and computes no threshold (@0wrjurj0), and this
    screen supplies neither: a line naming no witness mints an unwitnessed identifier, and
    a line naming witnesses has to name a threshold too — the library's refusal, arriving
    here through the person-facing door.

    A witness is named by an alias or an identifier this lockbox already knows, never by a
    URL; a delegator must be somebody this lockbox holds an entry for, because keripy
    answers a delegator that is not an AID with a ``ValidationError`` rather than anything
    heti could render.
    """
    # The line is read before the session is consulted, the way every V1a verb reads it:
    # a shape nobody could act on is refused whether or not a lockbox is open.
    words, flags = _flagged(arguments, "mint", singles=("alias", "toad", "delegator"),
                            repeated=("witness",), switches=("do-not-delegate",))
    if words:
        raise errors.COMMAND_MALFORMED(
            cause=f"mint takes flags only, and {words[0]} is not one"
        )
    stated = None if flags.get("toad") is None else _whole(flags["toad"])
    box = _open_lockbox(session)
    designated = tuple(_designated(box, given) for given in flags["witness"])
    delegator = (None if flags.get("delegator") is None
                 else _locate(box, flags["delegator"]).aid)
    try:
        facet = _finish(box.mint(witnesses=designated, toad=stated,
                                 alias=flags.get("alias"), delegator=delegator,
                                 do_not_delegate=flags["do-not-delegate"]))
    except TypeError as failure:
        raise errors.COMMAND_MALFORMED(cause=str(failure)) from failure

    console = session.console
    console.out.write(_whois_screen(facet, console.style))
    if not facet.approved:
        # A delegated mint returning unapproved is the normal outcome of step one rather
        # than a failure (@8vhr5458), so the screen says what is missing and who has it.
        console.out.write(
            "This identifier awaits its delegator's approval, and nothing signed under it "
            "can be verified until that approval arrives.\n" + _next_delegation_steps(_name(facet))
        )
    return 0


def publish_command(arguments: list[str], session: Session) -> int:
    """Finish the receipting of an identifier's latest key event, and report where it got to.

    The one situation this exists for: a mint fell short of its toad, so there is no
    follow-on act to carry the retry, and the identifier nonetheless exists and is owed its
    receipts (@0jqunqv7). It reports rather than refuses, because whether falling short
    matters is the person's judgment and not heti's.

    No capacity echo: publishing asserts nothing new — it re-submits an event that was
    already signed — so there is no capacity in play that the screen would be hiding.
    """
    query = _query(arguments, "publish <alias>")
    box = _open_lockbox(session)
    facet = _mine(box, query)
    wanted = facet.key_state.witness_threshold
    reached = _finish(facet.publish())
    lines = [f"{_name(facet)}'s latest key event needs {wanted} witness receipts."]
    if reached >= wanted:
        lines.append(f"Publishing reached {reached} of them, so the event is fully witnessed.")
    else:
        lines.append(f"Publishing reached {reached} of them, so the event is still short.")
        lines.append(
            f"Run `publish {_name(facet)}` again once the witnesses that did not answer "
            f"are reachable; the event is in this lockbox's key history either way."
        )
    session.console.out.write("\n".join(lines) + "\n")
    return 0


def rotate_command(arguments: list[str], session: Session) -> int:
    """Rotate an identifier's keys, and say what the witness posture became.

    Performed **as the identifier it names**, which is the capacity echoed — `use` sets
    which identifier the commands that take no target act as, and this one takes a target
    (docs/tui-design.md §3).

    Silence means "as before": with no witness flag the set and its threshold carry
    forward, and never become anything heti would have chosen (@0wrjurj0). The screen says
    which of the two happened, so the posture is never a silent inheritance.
    """
    words, flags = _flagged(arguments, "rotate", singles=("toad",),
                            repeated=("cut", "add"))
    query = _query(words, "rotate <alias>")
    stated = None if flags.get("toad") is None else _whole(flags["toad"])
    box = _open_lockbox(session)
    facet = _mine(box, query)
    state = _finish(facet.rotate(
        cuts=[_designated(box, given) for given in flags["cut"]],
        adds=[_designated(box, given) for given in flags["add"]],
        toad=stated,
    ))
    asked = bool(flags["cut"] or flags["add"]) or stated is not None
    name = _name(facet)
    console = session.console
    console.out.write(
        f"Acting as {name}.\n"
        f"Rotated {name} to sequence number {state.sn}.\n"
        f"Signing keys: {len(state.keys)}, threshold {state.threshold}\n"
        f"Witnesses: {len(state.witnesses)}, threshold {state.witness_threshold} — "
        f"{'as you asked' if asked else 'carried forward, because silence means as before'}.\n"
    )
    if not facet.approved:
        console.out.write(
            "This rotation is an establishment event of its own, so it awaits your "
            "delegator's approval all over again.\n" + _next_delegation_steps(name)
        )
    return 0


def abandon_command(arguments: list[str], session: Session) -> int:
    """Give an identifier's future up for good, after saying plainly what that costs.

    The protocol has no undo for this — an empty next-key commitment ends a key history
    permanently — so the ceremony is `confirm`'s, with its deliberate friction: the
    consequences in plain sentences, and a whole word to type, because y/n is what people
    answer without reading. Anything else, and the end of input, decline.

    An identifier that is already abandoned is refused before the question is asked. The
    library would refuse the mutation anyway; asking somebody to type a word whose answer
    cannot matter is the part worth avoiding.
    """
    query = _query(arguments, "abandon <alias>")
    box = _open_lockbox(session)
    facet = _mine(box, query)
    state = facet.key_state
    if state.abandoned:
        raise produce_errors.ABANDONED(aid=state.aid, sn=state.sn)
    name, console = _name(facet), session.console
    console.out.write(
        f"Acting as {name}.\n"
        f"Abandoning {name} commits it to no next keys at all: it can never rotate, "
        "anchor or delegate again, and no later key event will ever be accepted into its "
        "history.\n"
        "Nothing in KERI undoes this — not you, not a witness, not a new key.\n"
    )
    try:
        word = console.ask("Type the word abandoned to go through with it: ")
    except EOFError as failure:
        raise errors.ABANDON_DECLINED() from failure
    if word != "abandoned":
        raise errors.ABANDON_DECLINED()
    ended = _finish(facet.abandon())
    console.out.write(
        f"Abandoned {name} at sequence number {ended.sn}.\n"
        "It can still sign, and every verifier now sees an identifier whose history "
        "ended there.\n"
    )
    return 0


def delegation_command(arguments: list[str], session: Session) -> int:
    """The three acts of a delegation, each carrying its bytes through a file.

    Neither party can finish a delegation alone, which is the security property rather
    than an inconvenience (@8vhr5458), and heti carries nothing between them: the artifacts
    are ordinary KEL bytes, so the transport stays the caller's — a file here, and whatever
    moves that file is the deployment's own business.

    One verb with three ceremonies rather than three verbs, because they are one ceremony
    seen from two sides and naming them together is how a person finds the other side.
    """
    if not arguments or arguments[0] not in _DELEGATION:
        raise errors.COMMAND_MALFORMED(
            cause="the shape is `delegation request|approve|accept …`"
        )
    return _DELEGATION[arguments[0]](arguments[1:], session)


def _delegation_request(arguments: list[str], session: Session) -> int:
    """Write what a delegator must approve: this identifier's whole key history.

    No capacity echo. The identifier is named on the line, and nothing is signed here —
    a request is a read of a key history, which is why it can be produced by an identifier
    that cannot yet act at all.
    """
    words, flags = _flagged(arguments, "delegation request", switches=("force",))
    if len(words) != 2:
        raise errors.COMMAND_MALFORMED(
            cause="the shape is `delegation request <alias> <file>`"
        )
    query, path = words
    box = _open_lockbox(session)
    facet = _mine(box, query)
    written = _write_bytes(path, facet.approval_request(), force=flags["force"])
    session.console.out.write(
        f"Wrote {written} bytes to {path}.\n"
        "That file is your delegator's to approve. When they hand one back, finish with "
        f"`delegation accept {_name(facet)} <file>`.\n"
    )
    return 0


def _delegation_approve(arguments: list[str], session: Session) -> int:
    """Seal somebody's request into the key history of the identifier one is acting as.

    The approver is the active facet and not an argument, because approving is exactly the
    act a capacity performs: it writes a claim into that identifier's own key history,
    permanently. So the capacity is echoed, and an unset one is asked for rather than
    guessed at (docs/tui-design.md §3).
    """
    words, flags = _flagged(arguments, "delegation approve", switches=("force",))
    if len(words) != 2:
        raise errors.COMMAND_MALFORMED(
            cause="the shape is `delegation approve <in-file> <out-file>`"
        )
    source, target = words
    acting = session.acting()
    approval = _finish(session.active.approve(request=_read_bytes(source)))
    written = _write_bytes(target, approval, force=flags["force"])
    session.console.out.write(
        f"Acting as {acting}.\n"
        f"Wrote {written} bytes to {target}.\n"
        "That file is the approval. The identifier that asked for it takes it up with "
        "`delegation accept`.\n"
    )
    return 0


def _delegation_accept(arguments: list[str], session: Session) -> int:
    """Take up a delegator's approval, and report the state that leaves the identifier in.

    The seal is found in the bytes rather than trusted from them, which is the library's
    doing; what the screen adds is the answer to the only question a person has here,
    which is whether this identifier can act now.
    """
    if len(arguments) != 2:
        raise errors.COMMAND_MALFORMED(
            cause="the shape is `delegation accept <alias> <file>`"
        )
    query, path = arguments
    box = _open_lockbox(session)
    facet = _mine(box, query)
    _finish(facet.accept(approval=_read_bytes(path)))
    session.console.out.write(
        f"{_name(facet)} took up the approval: its delegator has sealed its latest key "
        "event.\n"
        f"Approved: {'yes' if facet.approved else 'no'}.\n"
    )
    return 0


# --- what waits (V6a) ---------------------------------------------------------
#
# A read model over the escrows keripy already keeps (@3k0l2kdk), so this screen needs no
# transport and no background loop and never touches a courier. It is not performed in a
# capacity — the queue is the lockbox's, and a queue that ranged over one identifier would
# hide exactly the fact it exists to show — so it echoes no acting identifier.
#
# The library's rows carry `waiting_on_me` as a field. This screen refuses to render it as a
# column: whose move it is IS the question a person opens a wallet with, so it is what the
# screen is grouped by.

_ACTS = {
    produce_pending.DELEGATION_APPROVAL: "a delegator's approval",
    produce_pending.WITNESS_RECEIPTS: "witness receipts",
    produce_pending.MULTISIG_INCEPTION: "its members' signatures",
}
"""What each kind of act is called on screen, by the library's own word for it.

A lookup with a fall-through rather than a closed enumeration, because ``Pending.act`` is a
plain string so a later kind is a new row and not a breaking change — and a screen with no
prose for one says the library's word rather than dropping the row. The register's
degrade-never-fail rule, one layer along.

A multisig short of its signatures is always somebody else's move, because deriving one is what
signs it — this party has already contributed. So no row of that kind reaches the half of the
screen that names a remedy, and nothing here suggests a person can finish it themselves.
"""

_IN_FLIGHT = {
    (True, 0): "One thing is in flight here, and the next move on it is somebody else's.",
    (True, 1): "One thing is in flight here, and it is yours to move.",
    (False, 0): "{total} things are in flight here, and none of them is yours to move.",
    (False, 1): "{total} things are in flight here, and one of them is yours to move.",
    (False, 2): "{total} things are in flight here, and {mine} of them are yours to move.",
}
"""The line a person reads on the way in, per shape — `_FOUND_NONE`'s idiom.

Keyed by whether there is exactly one thing and by how many of them are this party's, capped
at two, because the third key is the only one that needs the number spelled out. A table
rather than an expression so the grammar of each is written out where it can be read.
"""


def pending_command(arguments: list[str], session: Session) -> int:
    """Everything this lockbox has in flight, led by whose move each one is."""
    _no_arguments(arguments, "pending")
    box = _open_lockbox(session)
    rows = box.pending()
    if not rows:
        session.console.out.write("Nothing here is in flight.\n")
        return 0
    _pending_screen(session.console, box, rows)
    return 0


def _pending_screen(console, box, rows) -> None:
    """The queue, in two headed halves, with the parties still owed named under each row.

    Rows keep the order the library gave them — ``(aid, sn, act)`` — so a screen refreshing
    sees the same list rather than a reshuffle, and one identifier waiting two ways at one
    sequence number stays two rows.

    The remedies are named once, under the half they belong to — `_reresolution_screen`'s
    idiom. Naming a command per row would repeat one of two strings down the screen, and
    naming them under a half whose own column already separates the kinds reads better.
    """
    style = console.style
    mine = [row for row in rows if row.waiting_on_me]
    for heading, half in (("Yours to move:", mine),
                          ("Waiting on somebody else:",
                           [row for row in rows if not row.waiting_on_me])):
        if not half:
            continue
        console.out.write(style.label(heading) + "\n")
        drawn = _rows([
            (safe(row.alias or row.aid), render_pill(row.aid),
             _ACTS.get(row.act, safe(row.act)), f"{row.held} of {row.needed}")
            for row in half
        ], style)
        for line, row in zip(drawn, half):
            console.out.write("  " + line + "\n")
            for aid in row.missing:
                console.out.write(f"      owed by {_party(box, aid, style)}\n")
    if mine:
        console.out.write(
            "Run `publish <alias>` for the witness receipts, and `delegation request "
            "<alias> <file>` for an approval a delegator owes you.\n"
        )


def _in_flight(session: Session) -> None:
    """One line on the way into a lockbox, and silence when nothing waits.

    Silent is the whole of the empty case: a line saying nothing is happening would be a
    line a person learns to skip, and the queue is worth reading precisely because it only
    speaks when there is something in it.
    """
    rows = session.lockbox.pending()
    if not rows:
        return
    mine = sum(1 for row in rows if row.waiting_on_me)
    sentence = _IN_FLIGHT[len(rows) == 1, min(mine, 2)]
    session.console.out.write(
        sentence.format(total=len(rows), mine=mine)
        + " Type `pending` to see what waits.\n"
    )


# --- the multisig ceremony (V6b) ----------------------------------------------
#
# One verb with four ceremonies, exactly as `delegation` is one verb with three, and for the
# same reason: they are one ceremony seen from every member's side, and naming them together
# is how a person finds the others.
#
# The ceremony is symmetric (@7eqlgph8). A multisig identifier is the SAID of its inception
# event, that event is a pure function of the configuration, and every member holding the same
# configuration derives the same identifier — so there is no lead, no role flag, and no resume
# verb, because assembling again with whatever signatures are in hand IS resuming.
#
# propose, join and assemble all sign or fold, so each is performed in a capacity and echoes
# it. `review` signs nothing, and still names the capacity in its own first sentence: half of
# what a review answers is who *you* are in this configuration, and a screen that left that
# implicit would be answering a question it had not asked.


def multisig_command(arguments: list[str], session: Session) -> int:
    """The four acts of a multisig ceremony, each carrying its bytes through a file."""
    if not arguments or arguments[0] not in _MULTISIG:
        raise errors.COMMAND_MALFORMED(
            cause="the shape is `multisig propose|review|join|assemble …`"
        )
    return _MULTISIG[arguments[0]](arguments[1:], session)


def _multisig_propose(arguments: list[str], session: Session) -> int:
    """Build this member's copy of a configuration, sign it, and write it out.

    ``<alias>`` names the identifier locally, which costs a round trip: the library's verb
    returns bytes rather than a facet, so the identifier those bytes derive is learned by
    reviewing them and the name is set on the facet afterwards. Two public reads, named here
    rather than apologized for.

    The roster is sorted lexicographically on the way out, so the identifier is a pure
    function of the member *set* plus the policy rather than of who proposed first — which is
    why the screen says the order the configuration fixes rather than the order that was typed.
    """
    words, flags = _flagged(arguments, "multisig propose",
                            singles=("threshold", "next-threshold", "toad", "delegator"),
                            repeated=("member", "witness"), switches=("force",))
    if len(words) != 2:
        raise errors.COMMAND_MALFORMED(
            cause="the shape is `multisig propose <alias> <file>`, with the members and the "
                  "thresholds as flags"
        )
    alias, path = words
    if not flags["member"]:
        raise errors.COMMAND_MALFORMED(
            cause="a configuration names every member with `--member <alias-or-identifier>`, "
                  "the identifier you are acting as included"
        )
    if flags.get("threshold") is None:
        raise errors.COMMAND_MALFORMED(
            cause="a configuration says how many members have to sign, with `--threshold <n>` "
                  "or one weight per member"
        )
    stated = None if flags.get("toad") is None else _whole(flags["toad"])
    signing = _threshold(flags["threshold"])
    rotating = (None if flags.get("next-threshold") is None
                else _threshold(flags["next-threshold"]))
    box = _open_lockbox(session)
    acting = session.acting()
    # Before anything is derived. Deriving is permanent — the store keeps the identifier and
    # this member's signature on it — so a path that is already taken must not cost a person
    # an identifier they never meant to make.
    _free(path, force=flags["force"])
    designated = tuple(_designated(box, given) for given in flags["witness"])
    delegator = (None if flags.get("delegator") is None
                 else _locate(box, flags["delegator"]).aid)
    proposal = session.active.propose_group(
        members=[_member(box, given) for given in flags["member"]],
        isith=signing, nsith=rotating, witnesses=designated, toad=stated,
        delegator=delegator,
    )
    described = session.active.review_group(proposal=proposal)
    written = _write_bytes(path, proposal, force=flags["force"])
    box.facet(aid=described.gid).rename(alias=alias)

    console = session.console
    console.out.write(
        f"Acting as {acting}.\n"
        + _proposal_screen(box, described, acting, console.style)
        + f"Wrote {written} bytes to {path}.\n"
        + f"It is called {safe(alias)} here from now on, and `identifiers` lists it while "
          "its members sign.\n"
        + "Send that file to every other member. Each of them answers with `multisig join`, "
          "and any member folds the answers in with `multisig assemble <alias> "
          "<proposal-file> <signature-file>...`.\n"
    )
    return 0


def _multisig_review(arguments: list[str], session: Session) -> int:
    """The consent surface: what joining would commit this member to, and nothing done.

    Review reports drift and refuses nothing (@9m5urzxh), which is exactly why it is worth a
    screen: a person needs to see *which* member moved and *why* a configuration went stale,
    and an exception would be a dead end where a table is an answer.
    """
    # Read through `_flagged` rather than `_one_argument` so a flag is refused by its own
    # name: the flag a person will try here is `--force`, and the answer worth reading is that
    # this ceremony writes nothing at all rather than that the line had one word too many.
    words, _ = _flagged(arguments, "multisig review")
    if len(words) != 1:
        raise errors.COMMAND_MALFORMED(
            cause=f"the shape is `multisig review <file>`, and {len(words)} arguments arrived"
        )
    path = words[0]
    box = _open_lockbox(session)
    acting = session.acting()
    described = session.active.review_group(proposal=_read_bytes(path))
    console = session.console
    console.out.write(_proposal_screen(box, described, acting, console.style))
    if not described.is_mine:
        console.out.write(
            "You are not among its members, so there is nothing here for you to sign. "
            "Whoever sent it either meant somebody else or built the wrong list of "
            "members.\n"
        )
    elif not _moved(described):
        console.out.write(
            f"Joining signs this configuration as {acting} and commits you to the "
            f"identifier above. Run `multisig join {path} <out-file>` when its members and "
            f"thresholds are what you expect.\n"
        )
    return 0


def _multisig_join(arguments: list[str], session: Session) -> int:
    """Sign somebody's configuration as this member, and say what that committed to."""
    words, flags = _flagged(arguments, "multisig join", switches=("force",))
    if len(words) != 2:
        raise errors.COMMAND_MALFORMED(
            cause="the shape is `multisig join <in-file> <out-file>`"
        )
    source, target = words
    box = _open_lockbox(session)
    acting = session.acting()
    proposal = _read_bytes(source)
    # The same order propose keeps, and for the same reason: joining derives and signs, which
    # the store keeps, so a path already taken must not cost a signature nobody can retract.
    _free(target, force=flags["force"])
    signature = session.active.join_group(proposal=proposal)
    written = _write_bytes(target, signature, force=flags["force"])
    described = session.active.review_group(proposal=proposal)

    console = session.console
    console.out.write(
        f"Acting as {acting}.\n"
        f"You signed this configuration as {acting}, which commits you to the identifier it "
        f"derives.\n"
        + "\n".join(_identifier_lines("The identifier you signed for:", described.gid,
                                      console.style)) + "\n"
        + f"Wrote {written} bytes to {target}.\n"
        + "Send that file to whoever is assembling — any member can, with `multisig "
          "assemble <alias> <proposal-file> <signature-file>...`.\n"
        + "It appears among your own identifiers from now on; `rename` gives it a name of "
          "your own here.\n"
    )
    return 0


def _multisig_assemble(arguments: list[str], session: Session) -> int:
    """Fold the members' signatures in, and report honestly what is still owed.

    An incomplete assembly is the normal outcome of a multi-step ceremony rather than a
    failure, so it answers with status 0 and says what it is waiting for. Whether the
    identifier is complete is asked of the store and never of heti's own arithmetic; what the
    files carry is a separate question, and the screen says which is which.
    """
    words, _ = _flagged(arguments, "multisig assemble")
    if len(words) < 2:
        raise errors.COMMAND_MALFORMED(
            cause="the shape is `multisig assemble <alias> <in-file> <signature-file>...`, "
                  "and a ceremony with no signatures in hand yet still names the two files"
        )
    alias, source, rest = words[0], words[1], words[2:]
    box = _open_lockbox(session)
    acting = session.acting()
    proposal = _read_bytes(source)
    signatures = [_read_bytes(each) for each in rest]
    group = _finish(session.active.assemble_group(
        proposal=proposal, signatures=signatures, alias=alias,
    ))
    described = session.active.review_group(proposal=proposal)
    console, style = session.console, session.console.style
    console.out.write(f"Acting as {acting}.\n")
    if group.complete:
        console.out.write(
            f"{safe(alias)} is complete: its members' signatures met the threshold its "
            f"configuration set, and it can act now.\n"
            + "\n".join(_identifier_lines("The identifier it is:", described.gid, style))
            + "\n"
        )
        return 0

    # Who signed is read out of the artifacts rather than out of the store, and the sentence
    # says so: the store answers whether the identifier is complete, and only the files can
    # answer whose endorsement is in this pile.
    signed = {described.proposer, session.active.aid} | {
        session.active.review_group(proposal=each).proposer for each in signatures
    }
    console.out.write(
        f"{safe(alias)} is not complete yet, which is the normal way through a ceremony "
        f"rather than a failure.\n"
        + "\n".join(_identifier_lines(
            "The identifier it will be, once enough of its members have signed:",
            described.gid, style)) + "\n"
        + f"Its configuration takes "
          f"{_threshold_words(described.threshold, len(described.members))}, and "
          f"{len(signed)} of them signed in what you handed me:\n"
    )
    for line in _rows([
        (f"{at + 1}.", _member_name(member), render_pill(member.aid),
         "signed" if member.aid in signed else "not signed")
        for at, member in enumerate(described.members)
    ], style):
        console.out.write("  " + line + "\n")
    console.out.write(
        "Assembling again with more signature files is how you resume; there is no separate "
        "command for it.\n"
    )
    return 0


# --- what a proposal says, as a screen ---


def _proposal_screen(box, described, acting: str, style: Style) -> str:
    """One configuration, rendered whole — the screen `review` is and `propose` echoes.

    This is vlei-qvi's participant-and-configuration table, which its own documentation treats
    as the thing a member reads before agreeing. Every member is here, marked as this lockbox
    knows them, with the weight that binds to them and whether their keys have moved off what
    the configuration pinned.

    The members are rendered in the order the artifact carries and are **never sorted**, which
    is the one place a screen here departs from `_listing`: the same members in another order
    derive another identifier, and a weighted threshold binds by index (@8se38kck, @0zv3wt9w).
    """
    members = described.members
    weighted = isinstance(described.threshold, tuple)
    lines = [
        f"A multisig identifier, proposed by {_party(box, described.proposer, style)}.",
        f"Its keys would be held by {len(members)} parties, "
        + (f"{acting} among them" if described.is_mine else f"and {acting} is not one of them")
        + ". Reading this commits you to nothing"
        + ("; joining is what signs." if described.is_mine else "."),
        "",
    ]
    lines += _identifier_lines("The identifier this configuration derives:", described.gid,
                               style)
    lines += [
        "",
        style.label("Its members, in the order this configuration fixes — the same members "
                    "in another order are another identifier:"),
    ]
    table = []
    for at, member in enumerate(members):
        row = [f"{at + 1}.", _member_name(member), render_pill(member.aid)]
        if weighted:
            row.append(described.threshold[at])
        table.append(tuple(row + [_member_standing(box, member), _moved_words(member)]))
    for line, member in zip(_rows(table, style), members):
        lines.append("  " + line)
        if not _member_named(member):
            # The one value on the row a person may need to copy — to resolve a member they
            # have not been introduced to — so it gets the bare line every other expansion
            # gives an identifier, rather than padding the name column out to 44 characters.
            lines.append(f"      {member.aid}")
    lines += [
        "",
        f"Signing anything it does takes "
        f"{_threshold_words(described.threshold, len(members))}.",
        "Rotating its keys later takes the same." if described.next_threshold ==
        described.threshold else
        f"Rotating its keys later takes "
        f"{_threshold_words(described.next_threshold, len(members))}.",
        "",
    ]
    if described.witnesses:
        lines.append(style.label(
            f"Its {len(described.witnesses)} witnesses, {described.witness_threshold} of "
            f"which must receipt every key event:"
        ))
        lines += [f"  {_party(box, aid, style)}" for aid in described.witnesses]
    else:
        lines.append("No witnesses are named, so no other machine has to receipt what it does.")
    if described.delegator is None:
        lines.append("It has no delegator, so no identifier above it has to approve what it "
                     "does.")
    else:
        lines.append(f"It is delegated by {_party(box, described.delegator, style)}, whose "
                     f"approval its inception needs before it can act.")
    moved = [member for member in described.members if member.moved]
    unknown = [member for member in described.members if member.moved is None]
    if moved:
        lines.append(
            "These members' keys have moved since this configuration was made: "
            + ", ".join(_member_name(member) for member in moved)
            + ". Everybody holding it now derives a different identifier than the one above, "
              "so joining refuses it. Ask whoever proposed it for a configuration made since "
              "the move."
        )
    if unknown:
        lines.append(
            "This lockbox holds no key history for these members, so I cannot say whether "
            "their keys still match what this pins: "
            + ", ".join(_member_name(member) for member in unknown)
            + ". Running `resolve <url>` for them settles that before you sign."
        )
    return "\n".join(lines) + "\n"


def _identifier_lines(label: str, aid: str, style: Style) -> list[str]:
    """A party's identifier as `whois` shows one: the whois line, then the bare value.

    Two lines and not one, for the reason the expand affordance exists at all — the whois
    line's glyph prefix rides along on a line selection, and a base64url value contains ``-``
    and ``_``, which terminals disagree about as word boundaries (docs/tui-design.md §4).
    """
    return [style.label(label), paint(render_whois(aid), style), aid]


def _member_named(member) -> str:
    """The alias this lockbox knows a member under, filtered, or nothing at all.

    Read through ``safe`` here and nowhere else, so every later decision about the name — what
    the row says, and whether the value goes on a line below it — is made on the filtered
    string rather than on what a counterparty wrote.
    """
    return safe(member.alias or "")


def _member_name(member) -> str:
    """A member by the alias this lockbox knows it under, or by nothing at all.

    An un-aliased member is not named here and the screen says exactly that, with the value
    itself on a line below the row. Inventing a name would be the worse lie; padding a table
    column out to a full identifier would push the columns a person is comparing off the edge
    of the terminal.
    """
    return _member_named(member) or "not named here"


def _member_standing(box, member) -> str:
    """How this lockbox knows a member — the doubt COIA's `0-` flag records, as words.

    The strongest thing this screen can do against a roster somebody else composed: an alias
    a counterparty suggested and nobody checked reads as one, beside a member the person
    confirmed themselves over a channel they trust.
    """
    if member.is_me:
        return "you"
    known = next((facet for facet in box.facets() if facet.aid == member.aid), None)
    if known is None:
        return "not in your contacts"
    if isinstance(known, produce.OwnFacet):
        return "another identifier of yours"
    return "a contact you confirmed" if known.confirmed else "a contact you have not confirmed"


def _moved_words(member) -> str:
    """Whether a member's keys still match what the configuration pinned.

    ``None`` is "cannot tell" and never "no" (@9m5urzxh): a proposal names members a reviewer
    may never have been introduced to, and an absent answer and an answer of no are different
    facts — only one of them is fixed by resolving somebody.
    """
    if member.moved is None:
        return "cannot tell"
    return "keys have moved" if member.moved else "keys unchanged"


def _moved(described) -> bool:
    """Whether any member has moved off what this configuration pinned."""
    return any(member.moved for member in described.members)


def _threshold(text: str):
    """A threshold as a person types it: a count, a list of weights, or keripy's own JSON.

    **Decimal in, hex on the wire.** keripy reads an m-of-n threshold as hexadecimal, so a
    person typing ``--threshold 10`` over sixteen members would otherwise be committing to
    sixteen signatures, permanently, with nothing on screen to show for it. This surface is
    the user register and that is exactly the kind of trap it exists to absorb — so the count
    is translated here and rendered back in decimal by `_threshold_words`. Do not "simplify"
    the translation away.

    The JSON form is taken because a real vLEI configuration is written in it
    (``["1/2", "1/2"]`` is a two-of-two written as weights), so one can be pasted verbatim —
    and because refusing brackets here would be heti deciding a person may not express
    something the library supports, including the nested form the library refuses by name.
    """
    if text.startswith("["):
        try:
            return json.loads(text)
        except ValueError as failure:
            raise errors.COMMAND_MALFORMED(
                cause=f"a threshold in brackets is a list of weights like "
                      f'["1/2", "1/2"], and {text} is not one'
            ) from failure
    if "," in text:
        return [part.strip() for part in text.split(",")]
    if not text.isdigit():
        raise errors.COMMAND_MALFORMED(
            cause=f"a threshold is a whole number of members, a list of weights like "
                  f'1/2,1/2, or the same list in brackets, and {text} is none of them'
        )
    return format(int(text), "x")


def _counted(sith: str) -> str:
    """One m-of-n threshold as a person reads it: decimal, whatever the artifact carries.

    A threshold heti wrote is hexadecimal by `_threshold`'s doing. A threshold that arrived in
    somebody else's proposal is whatever they wrote, so a value that is not a number at all is
    shown as it stands rather than crashing a screen over it.
    """
    try:
        return str(int(sith, 16))
    except ValueError:
        return safe(sith)


def _threshold_words(sith, members: int) -> str:
    """What it takes to sign, as a phrase — a count of members, or weights that add up."""
    if isinstance(sith, tuple):
        return "members whose weights add to at least 1, as the table gives them"
    return f"{_counted(sith)} of its {members} members"


def _member(box, given: str) -> str:
    """One member, named the way every other party is: an alias, a prefix, an identifier.

    A value this lockbox answers nothing for is passed on rather than refused here, because
    the library's own refusal is the better one: a member nobody has resolved has no key
    state to derive from, and that is what it says.
    """
    found = _answering(box, given)
    return given if found is None else found.aid


def _free(path: str, *, force: bool) -> None:
    """Refuse a path already taken **before** the act that would fill it.

    `_write_bytes` refuses one too, and this is not that check twice over: deriving a
    multisig identifier writes to the store permanently and signing cannot be retracted, so a
    mistyped path has to cost the refusal and nothing else.
    """
    if not force and os.path.exists(path):
        raise errors.FILE_EXISTS(path=path)


# --- backup and restore (V5) --------------------------------------------------
#
# Neither is performed in a capacity: a backup is the whole lockbox and a restore has no
# lockbox to be a capacity of, so neither echoes an acting identifier — the V1a convention
# for acts of the LOCKBOX, unchanged.
#
# What is peculiar to this pair is the session. `backup` **closes** the open lockbox, because
# a copy taken while somebody is writing to the store can hold a key history whose keys are
# not in the keystore (@6gd83l6k), and then opens it again with the passcode it just proved.
# `restore` touches the session not at all: what it produces is a lockbox on disk, opened by a
# passcode that is not necessarily the secret that opened the archive.


def backup_command(arguments: list[str], session: Session) -> int:
    """Write the open lockbox to one encrypted file, and say what that turned out to be.

    The passcode is asked for even though a lockbox is already open, and it is asked for
    rather than assumed because it is what the archive is **keyed** by: an archive keyed by a
    mistyped passcode would be discovered by whoever needed it, and the library proves it by
    opening the store before it writes anything (@0sp4ygs0).

    ``--secret`` chooses a different one and is a switch rather than a value, because a secret
    typed on a line goes into the shell's history and the terminal's scrollback. ``--force``
    writes over a file that is already there, matching what the delegation verbs do with the
    files they write.
    """
    words, flags = _flagged(arguments, "backup", switches=("force", "secret"))
    if len(words) != 1:
        raise errors.COMMAND_MALFORMED(
            cause="the shape is `backup <path>`, with --secret and --force as the only flags"
        )
    box = _open_lockbox(session)
    home, console = box.path, session.console
    passcode = console.ask_secret("Passcode: ")
    chosen = console.ask_secret("A secret for the backup: ") if flags["secret"] else None

    acting = None if session.active is None else session.active.aid
    session.lockbox, session.active = None, None
    box.close()
    try:
        report = produce.Lockbox.back_up(path=home, passcode=passcode, archive=words[0],
                                         secret=chosen, force=flags["force"])
    finally:
        _reopen(session, home, passcode, acting)

    console.out.write(
        f"Backed up to {safe(report.archive)}.\n"
        f"{report.size:,} bytes, {report.files} files, encrypted with AES-256.\n"
        + ("Only the secret you typed opens it, and this lockbox's passcode will not.\n"
           if chosen is not None else
           "Only this lockbox's passcode opens it, so keep the two of them apart.\n")
        + "I closed the lockbox while I copied it, so nothing could be caught half written; "
          "it is open again.\n"
    )
    return 0


def _reopen(session: Session, home: str, passcode: str, acting: str | None) -> None:
    """Put the lockbox back, and the capacity with it, if that passcode still opens it.

    The one way this fails is a passcode that does not open the lockbox, which is also why the
    backup failed — so the refusal a person reads is that one, and its own remedy is `open
    <path>`. Swallowing it here is what keeps the screen from reporting the same mistake twice.
    """
    try:
        session.lockbox = produce.Lockbox.open(path=home, passcode=passcode)
    except BakoboError:
        return
    session.active = None if acting is None else session.lockbox.facet(aid=acting)


def restore_command(arguments: list[str], session: Session) -> int:
    """Build a lockbox out of a backup, and say plainly what the backup could not carry.

    A restore is not a pure inverse and this screen is where that is said out loud: what a
    lockbox knows about where other parties live was true when the archive was made, and
    nothing in the archive can say which of those addresses has moved since. So the report is
    rendered as a table with the act that re-establishes each row named beside it, rather than
    as a warning nobody reads (@0sp4ygs0, @6rhk39t8).

    The lockbox is left closed and the session is untouched. The secret that opens an archive
    and the passcode that opens a lockbox are only the same string when nobody chose otherwise,
    so handing back an open store would mean asking for both secrets to do one thing.
    """
    if len(arguments) != 2:
        raise errors.COMMAND_MALFORMED(
            cause="the shape is `restore <archive> <path>`"
        )
    source, target = arguments
    console = session.console
    secret = console.ask_secret("Secret for the backup: ")
    report = produce.Lockbox.restore(archive=source, path=target, secret=secret)

    console.out.write(
        f"Restored to {safe(report.path)}.\n"
        f"{report.files} files, out of a backup made {safe(report.created)}.\n"
        f"Open it with `open {safe(report.path)}` — the secret that opened the backup and "
        f"the passcode that opens the lockbox are only the same thing if you made them so.\n"
    )
    if session.lockbox is not None:
        console.out.write("This did not change the lockbox you have open.\n")
    _reresolution_screen(console, report.reresolutions)
    return 0


_REMEDY = {
    produce.WITNESS: "witness",
    produce.CONTACT: "contact",
}
"""What each kind of row is called on screen. The library's own words, so the column a person
reads and the value a script matches on can never drift apart."""


def _reresolution_screen(console, rows) -> None:
    """The part of a restore that is not an inverse: where to look again, and what to type.

    A row per identifier, in the listing shape every other screen uses — the name first, the
    pill second, the kind third — and then the two commands, once, underneath. Naming the
    command per row would repeat one of two strings down the screen; naming them once under a
    table whose kind column already separates them says the same thing and reads.
    """
    if not rows:
        console.out.write("Nothing in it needs its whereabouts established again.\n")
        return
    console.out.write(
        "What this lockbox knew about where other parties live was true when the backup was "
        "made, and I can't tell which of it still is. Establish these again:\n"
    )
    _listing(console, [
        (safe(row.alias or row.aid), render_pill(row.aid), _REMEDY[row.role]) for row in rows
    ])
    console.out.write(
        "Run `refresh <alias>` for each contact, and `witness <url>` for each witness — only a "
        "witness can publish its own address, so that one needs the address rather than the "
        "identifier.\n"
    )


_DELEGATION: dict[str, Callable[[list[str], Session], int]] = {
    "request": _delegation_request,
    "approve": _delegation_approve,
    "accept": _delegation_accept,
}
"""The ceremony's three acts, by the word a person types after ``delegation``."""

_REGISTRY: dict[str, Callable[[list[str], Session], int]] = {
    "create": _registry_create,
}
"""The registry acts, by the word a person types after ``registry``.

One so far. It is a dispatch table rather than a bare `if` because `completions()` is built
from these tables, so an act that exists is an act the line offers — a rule that only pays
once there are two, and only holds if the first one was written this way."""

_MULTISIG: dict[str, Callable[[list[str], Session], int]] = {
    "propose": _multisig_propose,
    "review": _multisig_review,
    "join": _multisig_join,
    "assemble": _multisig_assemble,
}
"""The ceremony's four acts, by the word a person types after ``multisig``.

No lead among them and no resume beside them: every member runs the same four, and assembling
again with whatever signatures are in hand is what resuming is (@7eqlgph8).
"""


COMMANDS: dict[str, Callable[[list[str], Session], int]] = {
    "help": help_command,
    "quit": quit_command,
    "exit": quit_command,
    "open": open_command,
    "create": create_command,
    "use": use_command,
    "identifiers": identifiers_command,
    "contacts": contacts_command,
    "whois": whois_command,
    "find": find_command,
    "status": status_command,
    "kel": kel_command,
    "rename": rename_command,
    "registries": registries_command,
    "registry": registry_command,
    "issue": issue_command,
    "grant": grant_command,
    "admit": admit_command,
    "spurn": spurn_command,
    "revoke": revoke_command,
    "credentials": credentials_command,
    "credential": credential_command,
    "forget": forget_command,
    "schemas": schemas_command,
    "schema": schema_command,
    "learn": learn_command,
    "resolve": resolve_command,
    "confirm": confirm_command,
    "refresh": refresh_command,
    "witness": witness_command,
    "mint": mint_command,
    "publish": publish_command,
    "rotate": rotate_command,
    "abandon": abandon_command,
    "delegation": delegation_command,
    "multisig": multisig_command,
    "pending": pending_command,
    "backup": backup_command,
    "restore": restore_command,
}


# --- the small resolutions the verbs share ------------------------------------


def _no_arguments(arguments: list[str], usage: str) -> None:
    if arguments:
        raise errors.COMMAND_MALFORMED(
            cause=f"the shape is `{usage}`, with nothing after it"
        )


def _one_argument(arguments: list[str], usage: str) -> str:
    if len(arguments) != 1:
        raise errors.COMMAND_MALFORMED(
            cause=f"the shape is `{usage}`, and {len(arguments)} arguments arrived"
        )
    return arguments[0]


def _flagged(arguments: list[str], verb: str, *, singles=(), repeated=(), switches=()):
    """A line's flags, read in one pass: the words that were not flags, and what each carried.

    A single flag arrives as its value, a repeatable one as a tuple in the order given, and
    a switch as a bool — so a command reads its own arguments without any of them being
    positional except the ones it means to be. Every refusal here is decidable from the
    line alone, before a lockbox is asked anything: a flag the command does not take, a
    flag with nothing after it, and a single flag given twice.

    A value is taken verbatim, quoting and all, so an alias with spaces in it survives and
    a value that begins with two hyphens is still a value rather than the next flag. shlex
    has already done the quoting; second-guessing it here would only disagree with it.
    """
    words: list[str] = []
    given: dict = {name: () for name in repeated} | {name: False for name in switches}
    rest = list(arguments)
    while rest:
        word = rest.pop(0)
        if not word.startswith("--"):
            words.append(word)
            continue
        name = word[2:]
        if name in switches:
            given[name] = True
        elif name in singles or name in repeated:
            if not rest:
                raise errors.COMMAND_MALFORMED(
                    cause=f"`{word}` was given nothing to work with"
                )
            value = rest.pop(0)
            if name in repeated:
                given[name] += (value,)
            elif name in given:
                raise errors.COMMAND_MALFORMED(cause=f"`{word}` was given twice")
            else:
                given[name] = value
        else:
            raise errors.COMMAND_MALFORMED(cause=f"`{word}` is not a flag {verb} takes")
    return words, given


def _whole(text: str) -> int:
    """A count a person typed. Judged here so the library's own contract door is never reached.

    heti refuses a threshold that is not a whole number with a ``TypeError``, which is the
    right answer to a programmer and the wrong one to reach a REPL: it is not a
    ``BakoboError``, so it would leave through no door at all.
    """
    if not text.isdigit():
        raise errors.COMMAND_MALFORMED(
            cause=f"a threshold is a whole number of witnesses, and {text} is not one"
        )
    return int(text)


def _designated(box, given: str) -> str:
    """One witness, named the way every other party is named: an alias, a prefix, an identifier.

    A URL is refused by name rather than resolved, because learning where a witness lives
    and designating it are different acts and only the second is permanent (@6rhk39t8). A
    token that answers to nothing in this lockbox is passed on as an identifier: the
    library judges its shape and then whether an address is known, and both refusals are
    better than a guess made here.
    """
    if "://" in given:
        raise errors.WITNESS_IS_A_URL(given=given)
    found = _answering(box, given)
    return given if found is None else found.aid


def _write_bytes(path: str, payload: bytes, *, force: bool) -> int:
    """Write one ceremony's bytes where the person said, and nowhere else.

    Exclusive unless told otherwise: a path that already holds something is a refusal
    rather than a replacement, because what is there may be the only copy of somebody's
    ceremony. No temporary file beside it and no directory made on the way — the path
    named is the only path touched, so a mistyped one costs nothing but the refusal.
    """
    try:
        with open(path, "wb" if force else "xb") as sink:
            sink.write(payload)
    except FileExistsError as failure:
        raise errors.FILE_EXISTS(path=path) from failure
    except OSError as failure:
        raise produce_errors.FILESYSTEM_REFUSED(
            path=path, cause=failure.strerror or str(failure),
        ) from failure
    return len(payload)


def _read_bytes(path: str) -> bytes:
    """One ceremony's bytes, as they were handed over. Whatever they are, the library judges."""
    try:
        with open(path, "rb") as source:
            return source.read()
    except OSError as failure:
        raise produce_errors.FILESYSTEM_REFUSED(
            path=path, cause=failure.strerror or str(failure),
        ) from failure


def _next_delegation_steps(name: str) -> str:
    """Where a delegation goes next, as commands a person can type rather than a doctrine.

    An unapproved delegated event is the normal outcome of step one and not a failure
    (@8vhr5458), so whatever reports it says whose act comes next and what to type.
    """
    return (f"Send the request with `delegation request {name} <file>`, and finish with "
            f"`delegation accept {name} <file>` when your delegator answers.\n")


def _mark(facet) -> str:
    """The contacts kind column: an own facet is marked as such, and another party's
    entry carries its confirmed state — the doubt COIA's `0-` flag records, as a word."""
    if isinstance(facet, produce.OwnFacet):
        return "own"
    return "other, confirmed" if facet.confirmed else "other, unconfirmed"


def _listing(console, rows) -> None:
    """A table whose cells are words or pills: every column but the last padded to its
    widest cell, measured *before* anything is painted — the pad-before-paint rule in one
    place, because an escape sequence has width in bytes and none on the screen.

    A pill is measured by the width entviz reports for it and never by an assumed one: the
    width is a property of the value, constant within a value type and never across types
    (``[private reference]`` §3.2), so a listing that ever mixes types
    stays aligned without anything here knowing which types those are.

    Rows are ordered by their words alone. Every listing sorts by the name in its first
    column, and a pill has no meaningful order — comparing two of them would be comparing
    renderings of values that a lockbox already distinguishes byte-exactly.

    Sorting is what makes this a *listing* rather than a table, and it is the one thing the
    multisig screens do not want: the order a configuration fixes is part of what the
    identifier derives from, so `_rows` is the shared half and this is the sort in front of it.
    """
    for line in _rows(sorted(rows, key=lambda row: [cell for cell in row
                                                    if isinstance(cell, str)]),
                      console.style):
        console.out.write(line + "\n")


def _rows(rows, style: Style) -> list[str]:
    """The lines of a table, in the order given: every column but the last padded to its
    widest cell, measured *before* anything is painted."""
    widths = [max(_measured(row[at]) for row in rows) for at in range(len(rows[0]) - 1)]
    drawn = []
    for row in rows:
        padded = [_shown(cell, style) + " " * (width - _measured(cell))
                  for cell, width in zip(row, widths)]
        drawn.append("  ".join(padded + [_shown(row[-1], style)]))
    return drawn


def _measured(cell) -> int:
    """One cell's printable width: a pill reports its own, and a word is its characters."""
    return len(cell) if isinstance(cell, str) else cell.width


def _shown(cell, style: Style) -> str:
    """One cell's characters, painted if it is a pill — heti paints nothing else in a
    listing, and never paints a pill itself (docs/tui-design.md §4)."""
    return cell if isinstance(cell, str) else paint(cell, style)


def _query(arguments: list[str], usage: str) -> str:
    """The rest of the line as one lookup query, joined the way ``use`` joins it: an
    alias is remembered as a person and a role, not a token, so spaces are expected."""
    if not arguments:
        raise errors.COMMAND_MALFORMED(
            cause=f"the shape is `{usage}`, and nothing to look up was given"
        )
    return " ".join(arguments)


def _locate(box, query: str):
    """One entry, or the library's own refusal that this lockbox holds nothing like it."""
    found = _answering(box, query)
    if found is None:
        raise produce_errors.NO_SUCH_FACET(addressed=f"answering to {query}")
    return found


def _answering(box, query: str):
    """One entry, by alias first and by identifier prefix second, or ``None``; ambiguity refuses.

    Alias matching is exact after COIA query normalization — the same rule ``use``
    applies — and wins over a prefix, because an alias is the naming surface. The prefix
    fallback is what makes ``whois E…`` work from a value on the clipboard; several
    facets under one prefix (or one alias) are never guessed between.

    Nothing found is an answer rather than a refusal, because one caller wants the refusal
    and another wants to carry on: a witness this lockbox has no entry for is still a
    witness a person may name by its identifier.
    """
    sought = {query, normalize_query(query)}
    facets = box.facets()
    matches = [facet for facet in facets if facet.alias in sought]
    if not matches:
        matches = [facet for facet in facets if facet.aid.startswith(query)]
    if not matches:
        return None
    if len(matches) > 1:
        raise produce_errors.AMBIGUOUS_ALIAS(count=len(matches), alias=query)
    return matches[0]


def _mine(box, query: str):
    """One of this lockbox's own identifiers, which is what an act can be performed as."""
    facet = _locate(box, query)
    if not isinstance(facet, produce.OwnFacet):
        raise errors.FACET_NOT_MINE(alias=query)
    return facet


def _finish(coroutine):
    """The library's network verbs are async; the REPL is a synchronous flow. Each such
    command runs its one coroutine to completion on a fresh loop — the calling thread
    holds none, and holding one open between commands would be state the session model
    does not grant this layer (docs/tui-design.md §3)."""
    return asyncio.run(coroutine)


def _name(facet) -> str:
    """Alias first; an un-aliased facet is named by its identifier in full, because
    inventing a name would be a worse lie than showing the bytes (docs/tui-design.md §4)."""
    return safe(facet.alias or facet.aid)


def _schema_name(entry) -> str:
    """A schema's title, or its SAID when it declares none.

    The same rule an identifier follows: a name the artifact gives itself is shown, and
    where there is none the value stands for itself in full rather than being invented
    (docs/tui-design.md §4). A title is not unique and is never a key — it is the schema's
    own word about itself, and the SAID is what names it.
    """
    return safe(entry.title or entry.said)


def _schema_state(entry) -> str:
    """Which of the two states this schema is in, as a word (@7xfg5kqq)."""
    return "known" if entry.known else "pointed at"


def _schema_kind(entry) -> str:
    """The same distinction as a sentence, for the screen that shows one schema whole."""
    if entry.known:
        return "a schema this lockbox knows"
    return "a schema this lockbox has only been pointed at"


def _schema_answering(box, query: str):
    """One schema, by its whole SAID or by the front of one — `_answering`'s convention.

    A schema has no alias to match, so the prefix is the whole of the lookup. Several
    schemas under one prefix are never guessed between, and none at all is the library's
    own refusal that this lockbox knows nothing by that name.
    """
    matches = [entry for entry in box.schemas() if entry.said.startswith(query)]
    if not matches:
        raise produce_errors.UNKNOWN_SCHEMA(said=query)
    if len(matches) > 1:
        raise errors.AMBIGUOUS_SCHEMA(count=len(matches), given=query)
    return matches[0]


def _schema_screen(entry, style: Style) -> str:
    """One schema, whole: what it is, where it can be fetched, and what it would ask for.

    The SAID gets the two lines an identifier gets on the `whois` screen and for the same
    reason (Q-2K8P): entviz's whois line, so the eye ties this screen to the row it came
    from, and then the bare value on a line of its own, which is the one form a terminal
    selection copies cleanly.

    What a schema declares is only readable once its bytes are here, so a pointed-at one
    says that rather than showing an empty list — an absent answer and an answer of nothing
    are different, and only one of them is fixed by fetching.
    """
    lines = [
        f"{_schema_name(entry)} — {_schema_kind(entry)}.",
        paint(render_whois(entry.said), style),
        style.label("Its full SAID, on a line of its own:"),
        entry.said,
    ]
    described, where = safe(entry.description or ""), safe_all(entry.oobis)
    asked = safe_all(entry.attributes)
    if described:
        lines.append(described)
    if where:
        lines.append(style.label("Where to fetch it:"))
        lines.extend(where)
    if not entry.known:
        lines.append(
            "Nobody has fetched it, so I can't say what issuing under it would ask for; "
            f"`learn {entry.said}` fetches it."
        )
    elif asked:
        lines.append(style.label("Issuing under it asks for:"))
        lines.extend(f"  {name}" for name in asked)
    else:
        lines.append(
            "It declares no attribute fields of its own, so issuing under it would ask "
            "for nothing."
        )
    return "\n".join(lines) + "\n"


_ROLES = {
    (False, False): None,
    (True, False): produce.HELD,
    (False, True): produce.ISSUED,
}
"""Which role each flag combination asks the library for. The words are the library's own,
so the column a person reads and the argument a script passes can never drift apart."""


def _credential_answering(facet, query: str):
    """One retained credential, by its whole SAID or by the front of one.

    ``_schema_answering``'s convention, one tier along: a credential has no alias either, so
    the prefix is the whole of the lookup, and several under one prefix are never guessed
    between. Nothing found is the library's own refusal — and it is asked of *this*
    identifier, because retention is per identifier and a credential another one keeps is
    not this one's to answer for (@368skmjs).
    """
    matches = [entry for entry in facet.credentials() if entry.said.startswith(query)]
    if not matches:
        raise produce_errors.NOT_RETAINED(aid=facet.aid, said=query)
    if len(matches) > 1:
        raise errors.AMBIGUOUS_CREDENTIAL(count=len(matches), given=query)
    return matches[0]


def _party(box, aid: str, style: Style) -> str:
    """A party named as the display doctrine names one: alias first, pill second (§4).

    An identifier this lockbox knows nothing about renders as itself, in full — inventing a
    name would be a worse lie than showing the bytes, and truncating one is never done.
    """
    known = next((facet for facet in box.facets() if facet.aid == aid), None)
    return f"{_name(known) if known is not None else aid}  {paint(render_pill(aid), style)}"


def _standing(facet, said: str) -> str:
    """Where a credential stands, computed now and never read back (@368skmjs).

    Three answers, and each says when it was arrived at. A verdict names the transaction
    state the retained evidence verifies to. A revocation is the issuer's public word and is
    reported as the answer rather than as a failure, because the screen asked a question and
    got one. And a check that could not run says that it could not — the one thing this line
    must never do is fall back on something remembered, which is the whole reason no verdict
    is stored anywhere.
    """
    try:
        verdict = _finish(facet.recheck(said=said, recency=RECHECK_RECENCY))
    except BakoboError as refusal:
        if refusal.code == produce_errors.ACDC_REVOKED.code:
            return ("Standing, checked just now: revoked. Only a fresh issuance could change "
                    "that.")
        return (f"I could not check where it stands just now ({refusal.code}): "
                f"{reword(refusal)[0]}")
    return f"Standing, checked just now: {verdict.state}."


def _credential_screen(box, facet, entry, name: str, style: Style) -> str:
    """One credential, whole: what is kept, who it is between, and where it stands.

    The SAID gets the same two lines a schema's does and for the same reason — entviz's
    whois line so the eye ties this screen to the row it came from, then the bare value,
    which is the one form a terminal selection copies cleanly.

    What the credential says is surfaced and never interpreted (@3pszqp): the fields it
    declares, in its own order, as text. An issuance time is shown only where the credential
    states one, attributed to it rather than asserted by heti.
    """
    lines = [
        f"{_schema_name(box.schema(said=entry.schema))} — a credential {name} "
        f"{'holds' if entry.role == produce.HELD else 'issued'}.",
        paint(render_whois(entry.said), style),
        style.label("Its full SAID, on a line of its own:"),
        entry.said,
        f"Issued by {_party(box, entry.issuer, style)}",
    ]
    if entry.issuee is None:
        lines.append("Issued to nobody: it names no holder, so it binds to none.")
    else:
        lines.append(f"Issued to {_party(box, entry.issuee, style)}")
    dated = safe(entry.issued_at or "")
    # One field is one line, and here a field is the pair: what an attribute is called and what
    # it says are shown together, so they are bounded together.
    declared = safe_all(f"{field}: {value}" for field, value in entry.attributes)
    if dated:
        lines.append(f"Issued at {dated}, by its own account.")
    if declared:
        lines.append(style.label("What it says:"))
        lines.extend(f"  {stated}" for stated in declared)
    else:
        lines.append("It states no attributes of its own.")
    lines.append(_standing(facet, entry.said))
    return "\n".join(lines) + "\n"


def _kind(facet) -> str:
    """The entry's kind as words — own or somebody else's, with the confirmed doubt
    stated for the latter, since color never carries a meaning alone.

    A multisig identifier says so and says how many others hold it (@7eqlgph8): it is one of
    mine that I happen to share, and the number is what keeps "multisig" from being read as
    shared key material — each member signs with keys of their own.
    """
    if isinstance(facet, produce.GroupFacet):
        return f"your own identifier, {_held(facet)}"
    if isinstance(facet, produce.OwnFacet):
        return "your own identifier"
    if facet.confirmed:
        return "somebody else's identifier, confirmed by you"
    return "somebody else's identifier, not yet confirmed"


def _whois_screen(facet, style: Style) -> str:
    """One entry, whole: the screen ``whois`` prints and ``resolve`` reuses.

    Two lines carry the identifier, deliberately (Q-2K8P). The first is entviz's whois
    line — every cell in its own color, opening with the same four glyphs as the pill in
    a listing, so the eye ties the expansion to the row it came from. The second is the
    value and nothing else: the whois line's prefix would ride along on a line selection,
    and a double-click cannot be relied on either, because a base64url value contains
    ``-`` and ``_`` and terminals disagree about whether those end a word. A row is a
    cheap price for a line a person can drag across and paste (docs/tui-design.md §4).

    Each OOBI sits on a line of its own for the same reason. The closing sentence is the
    corpus posture's standing caution, on every expansion rather than in a manual.
    """
    lines = [
        f"{_name(facet)} — {_kind(facet)}.",
        paint(render_whois(facet.aid), style),
        style.label("Its full identifier, on a line of its own:"),
        facet.aid,
    ]
    where = safe_all(facet.oobis)
    if where:
        lines.append(style.label("Reachable at:"))
        lines.extend(where)
    else:
        lines.append("No OOBIs are on record for it.")
    lines.append(
        "An alias carries no security claim; compare the full value, never a piece of it."
    )
    return "\n".join(lines) + "\n"


def _open_lockbox(session: Session):
    if session.lockbox is None:
        raise errors.NO_LOCKBOX_OPEN()
    return session.lockbox


def _adopt(session: Session, box) -> None:
    """The new lockbox replaces the old, which closes only after the new one is safely open.

    One lockbox at a time is the session model (docs/tui-design.md §3); the capacity is
    cleared with it, because a facet of a closed lockbox is not a capacity anyone holds.
    """
    prior, session.lockbox, session.active = session.lockbox, box, None
    if prior is not None:
        prior.close()
