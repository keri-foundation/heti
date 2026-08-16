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
import os
import shlex
from collections.abc import Callable

from heti.anchored import produce
from heti.anchored.produce import errors as produce_errors
from heti.coia import matches_alias, normalize, normalize_query
from heti.errors import BakoboError
from heti.tui import errors
from heti.tui.pill import paint, render_pill, render_whois
from heti.tui.register import reword
from heti.tui.safe import safe, safe_all
from heti.tui.session import Session
from heti.tui.style import Style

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
    """The verb tree a completer offers: every command, and delegation's three ceremonies.

    Built from the dispatch tables rather than written out again, so a command that exists
    is a command that completes, and a ceremony cannot be added without becoming offerable.
    """
    return dict.fromkeys(COMMANDS) | {"delegation": dict.fromkeys(_DELEGATION)}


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
    """
    _no_arguments(arguments, "identifiers")
    box = _open_lockbox(session)
    chosen = [facet for facet in box.facets() if isinstance(facet, produce.OwnFacet)]
    if not chosen:
        session.console.out.write("This lockbox holds none of your own identifiers.\n")
        return 0
    _listing(session.console, [
        (_name(facet), render_pill(facet.aid)) for facet in chosen
    ])
    return 0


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
    """
    rows = sorted(rows, key=lambda row: [cell for cell in row if isinstance(cell, str)])
    widths = [max(_measured(row[at]) for row in rows) for at in range(len(rows[0]) - 1)]
    style = console.style
    for row in rows:
        padded = [_shown(cell, style) + " " * (width - _measured(cell))
                  for cell, width in zip(row, widths)]
        console.out.write("  ".join(padded + [_shown(row[-1], style)]) + "\n")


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
    stated for the latter, since color never carries a meaning alone."""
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
