"""What a person types, and where it goes.

The dispatcher is thin on purpose. Every command resolves its arguments, asks the library
exactly one question, and hands the answer to the console; nothing in this module decides
anything about evidence. Errors leave through one door: every failure — the library's own
refusals and the handful this layer mints — is a ``BakoboError``, rendered by
:func:`heti.tui.errors.render_error` onto the error stream, and the returned status says
whether the command answered (0) or could not (2).

Aliases are matched with COIA query normalization (``heti.coia.normalize_query``), so
``use Marta Founder Acme`` finds ``marta-founder-acme,6``; a party is named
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
from heti.anchored.produce import lockbox as boxing
from heti.anchored.produce import grouping as produce_grouping
from heti.anchored.produce import sealing
from heti.anchored.produce import pending as produce_pending
from heti import coia
from heti.coia import matches_alias, normalize, normalize_query
from heti.errors import BakoboError, is_exactly
from heti.tui import aliasing
from heti.tui import fitness as judging
from heti.tui import config as configuring
from heti.tui import errors
from heti.tui.pill import paint, render_pill, render_whois
from heti.tui.register import reword
from heti.tui.safe import safe, safe_all
from heti.tui.session import Session
from heti.tui.style import Style
from heti.tui import throwaway, wizard

__all__ = ["COMMANDS", "completions", "help_text", "run_line"]

_SURFACE: tuple[tuple[str, str], ...] = (
    ("help", "Show every command and what it does."),
    ("open <path>", "Open the lockbox at <path>; I ask for its passcode."),
    ("create <path>", "Create a new lockbox at <path>; I ask for a passcode."),
    ("recovery", "Give an older lockbox a recovery code; I show it once."),
    ("use <alias>", "Act as the identifier <alias> names from now on."),
    ("identifiers", "List your own identifiers — the capacities you can act in."),
    ("contacts", "List your contacts — every identifier an OOBI resolution has established."),
    ("whois <alias-or-identifier-prefix>", "Show one entry whole: alias, kind, full identifier, OOBIs."),
    ("find <text>", "Search your contacts and identifiers by alias or by prefix."),
    ("status <alias>", "Summarize what an identifier's key state establishes."),
    ("kel <alias> [--full]", "List an identifier's key events, one line each."),
    ("rename <alias-or-identifier> <new-alias>", "Change your local alias; the identifier it names is untouched."),
    ("resolve <url> [--alias <text>]", "Resolve somebody's OOBI into your contacts."),
    ("remember <identifier> <alias>", "Write down an identifier that carries its own key, "
                                      "under a name you choose; nothing is fetched."),
    ("confirm <alias>", "Record that you checked who is behind a contact, over a trusted channel."),
    ("flags [<alias>] [--set <n>|--clear <n>]", "Show what the digits on a name mean and what "
                                                "would clear them; bare, list everything "
                                                "flagged."),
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
    ("temp-witness", "Stand up a witness of your own that serves only until this session "
                     "ends, so a first identifier has something to point at."),
    ("witness <url>", "Learn where a witness lives, so you can designate it by name."),
    ("mint [flags]", "Create an identifier of your own: --alias <text>, --witness "
                     "<alias-or-identifier> (once per witness), --toad <n>, --no-witnesses "
                     "to designate none on purpose, --delegator <alias-or-identifier>, "
                     "--do-not-delegate. With none of the witness flags, this lockbox's own "
                     "settings decide."),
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
                                                               "you resume; --out <file> for a "
                                                               "grant, which is the one act "
                                                               "whose result leaves here."),
    ("multisig rotate <alias> <file>", "Propose changing who holds a multisig identifier: "
                                      "--member <alias-or-identifier> (once per remaining "
                                      "member), --departing <alias-or-identifier> for somebody "
                                      "leaving, --threshold, --next-threshold, --cut, --add, "
                                      "--toad, --force writes over."),
    ("multisig registry create <file>", "Propose a registry under the multisig identifier you "
                                       "are acting as; --alias names it here, --force writes "
                                       "over."),
    ("multisig issue <schema> <file>", "Propose issuing a credential jointly; --registry <r>, "
                                      "--to <alias>, --force writes over."),
    ("multisig revoke <said> <file>", "Propose taking back a credential the group issued; "
                                     "--registry <r>, --force writes over."),
    ("multisig grant <said> --to <alias> <file>", "Propose handing a credential the group "
                                                 "issued to somebody outside it; --force "
                                                 "writes over. Assembling one needs --out "
                                                 "<file>, because a grant is the only act "
                                                 "here whose result leaves this lockbox."),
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
        "multisig": dict.fromkeys(_MULTISIG) | {
            "registry": dict.fromkeys(_MULTISIG_REGISTRY),
        },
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
    _worth_noticing(session)
    return 0


def create_command(arguments: list[str], session: Session) -> int:
    """Make a lockbox, and hand it a copy of whatever witness set this machine stands for.

    The one place the application's own configuration is read (`this.i` @7trt3us8). A copy
    rather than a reference: from here on the lockbox's own copy is the only thing consulted,
    so an edit to the application file changes what the *next* lockbox starts with and never
    what this one mints under. That is a surprise waiting for whoever edits it, which is why
    the screen says out loud that a copy was taken and where it went.

    Read **before** the passcode is asked for. A file the person mistyped costs them the
    refusal and nothing else: no secret typed, no lockbox on disk to clean up.
    """
    path = _one_argument(arguments, "create <path>")
    standing = configuring.read(session.config)
    passcode = session.console.ask_secret("Passcode: ")
    recovery = _new_confirmed_recovery(session.console)
    box = produce.Lockbox.create(path=path, passcode=passcode, recovery=recovery)
    _adopt(session, box)
    session.recovery = recovery
    console = session.console
    console.out.write(f"Created a new lockbox at {safe(box.path)}.\n")
    if standing is not None:
        copy = configuring.copy_into(box.path, standing)
        console.out.write(
            (f"I copied your heti settings into it: {_set_worded(standing)}.\n"
             if standing.oobis else
             "I copied your heti settings into it, and they name no witnesses.\n")
            + f"This lockbox reads its own copy at {safe(copy)} from now on, so editing "
              f"{safe(standing.source)} later changes what a new lockbox starts with and "
              f"never this one.\n"
        )
    return 0


def _new_confirmed_recovery(console, *, creating: bool = True) -> str:
    """Show a newly generated code once and require its exact confirmation."""
    code = produce.new_recovery_code()
    console.out.write(
        f"Your recovery code is {code}.\n"
        "Write it down and keep it apart from this lockbox and its backups. "
        "You need it to mint, rotate, or abandon an identifier. "
        "heti never stores it. If you lose it, none of this lockbox's identifiers "
        "can ever rotate again.\n"
    )
    for attempt in range(3):
        try:
            confirmed = console.ask("Type the recovery code back: ")
        except EOFError:
            confirmed = ""
        try:
            if sealing.canonical(confirmed) == code:
                return code
        except BakoboError:
            pass
        if attempt < 2:
            console.out.write("That did not match. Type the code exactly as shown.\n")
    if creating:
        raise errors.RECOVERY_UNCONFIRMED()
    raise errors.RECOVERY_NOT_SET()


def recovery_command(arguments: list[str], session: Session) -> int:
    """Give a pre-code lockbox its code, after the same confirmation as create."""
    _no_arguments(arguments, "recovery")
    box = _open_lockbox(session)
    if box.has_recovery:
        raise produce_errors.RECOVERY_EXISTS()
    code = _new_confirmed_recovery(session.console, creating=False)
    box.set_recovery(recovery=code)
    session.recovery = code
    session.console.out.write(
        "This lockbox now has a recovery code. Each existing identifier is still "
        "not split until you rotate it once with the code.\n"
    )
    return 0


def _set_worded(standing) -> str:
    """A witness set as a sentence fragment: how many, and how many have to answer."""
    count = len(standing.oobis)
    return (f"{count} witness{'' if count == 1 else 'es'}, and {standing.toad} of them must "
            f"receipt every key event")


def _posture(box, flags, stated):
    """Which witnesses a mint designates, the threshold that goes with them, and where from.

    The third value is the standing set **only when it was actually used**, because that is the
    one case a screen has to explain: a posture nobody typed. A line that named witnesses, a
    line that said none on purpose, and a lockbox with no settings in it all answer ``None``
    here, and the screen says nothing extra — which is what keeps a lockbox made before any of
    this existed behaving exactly as it did.

    Resolution happens here and nowhere earlier. The settings name witnesses by address, so
    this is where an address becomes an identifier that can be designated, and it is why
    ``create`` never touches the network.
    """
    if flags["witness"]:
        return tuple(_designated(box, given) for given in flags["witness"]), stated, None
    if flags["no-witnesses"]:
        return (), stated, None
    standing = configuring.read(configuring.lockbox_file(box.path))
    if standing is None or not standing.oobis:
        return (), stated, None
    designated = tuple(_finish(box.learn_witness(oobi=url)) for url in standing.oobis)
    return designated, (standing.toad if stated is None else stated), standing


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
    if isinstance(facet, produce.GroupFacet):
        facet = _contributing(box, facet, query, acting=session.active)
    elif not isinstance(facet, produce.OwnFacet):
        raise errors.FACET_NOT_MINE(alias=query)
    session.active = facet
    session.console.out.write(f"Acting as {session.acting()}.\n")
    return 0


def _contributing(box, group, name: str, *, acting=None):
    """The membership through which this lockbox acts for ``group``: the one current one.

    Acting for a multisig is the group's act made of members' contributions, and the
    contribution comes from one of my own identifiers (@6z382ntl). Exactly one current
    membership is the ordinary case and is chosen without asking. None means this lockbox only
    knows the group, or took part once and no longer does; more than one means two of my own
    identifiers are members, and heti will not guess which of them is acting (tick 6vtg).
    """
    # A group still collecting its inception signatures has no key history to read a span
    # from, so a member named in its roster counts: what it can do is refused by the library
    # with the coded wait, which is the honest answer, rather than called "not a member" here.
    current = [membership for facet in box.facets() if isinstance(facet, produce.OwnFacet)
               for membership in facet.memberships()
               if membership.group.aid == group.aid
               and (membership.current or not group.complete)]
    # The identifier a person is already acting as decides, when it is one of the members:
    # `use marta` then `multisig rotate the-board` contributes as marta, which is what was said.
    chosen = acting.member if isinstance(acting, produce.Membership) else acting
    preferred = [membership for membership in current
                 if chosen is not None and membership.member.aid == chosen.aid]
    if preferred:
        return preferred[0]
    if len(current) == 1:
        return current[0]
    if not current:
        raise errors.NOT_A_MEMBER_HERE(alias=name)
    raise errors.SEVERAL_MEMBERS_HERE(alias=name, count=len(current))


def identifiers_command(arguments: list[str], session: Session) -> int:
    """List the identifiers whose keys this lockbox holds — the capacities `use` adopts.

    The user-facing word for an own facet is *identifier* (the theory word never reaches
    a screen). Own entries only, and no flags: everything OOBI resolution has reached —
    other parties, and one's own once they are reachable — is `contacts`. Alias first,
    the full identifier when there is no alias, pill second; the name column is padded
    before anything is painted, and an identifier is only ever shown whole.

    A multisig is not listed here: it is a contact, before, during and after any membership,
    and what is one's own is the identifier taking part in it (@6z382ntl). `contacts` lists
    it, saying whether one of these identifiers takes part.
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
    """Who holds an identifier of one's own: this party, always — a multisig is a contact,
    listed under `contacts`, and what is one's own is the identifier taking part in it
    (@6z382ntl). Kept as a column so the listing reads the same as before."""
    return "yours alone"


def _multisig(facet) -> str:
    """A multisig as words: how many members it has, and whether one of mine is among them."""
    count = len(facet.members)
    return f"multisig of {count} member" + ("" if count == 1 else "s")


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
    query normalization, so ``Marta Founder`` finds ``marta-founder,6``. Nothing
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
    state = _established(facet)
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
    """Change what an entry is called. No confirmation dialog, deliberately: a rename is free,
    local, and has no protocol consequence at all — friction belongs on acts that assert
    something, and this one asserts nothing.

    Two forms, and they say different things (`this.i` @8t5uez4y). A second word is a **label**:
    this exact string, as typed, with no parts behind it — which is what a person asking for a
    name of their own is asking for, and the state every alias predating this is already in.
    Naming flags **compose**: heti holds who, in what role, in what scope, so changing one of
    them is one word and the alias follows. An entry that has parts keeps the ones this line
    does not mention, which is what makes a promotion `--role CFO` and nothing else.
    """
    words, flags = _flagged(arguments, "rename", singles=("who", "role", "scope"),
                            switches=("mine",))
    if not words:
        raise errors.COMMAND_MALFORMED(
            cause="the shape is `rename <alias-or-identifier> <new-alias>` — quote an "
                  "alias that has spaces in it"
        )
    composing = _naming_given(flags)
    if composing and len(words) != 1:
        raise errors.COMMAND_MALFORMED(
            cause="a new label and `--role` say different things about one entry"
        )
    if not composing and len(words) != 2:
        raise errors.COMMAND_MALFORMED(
            cause="the shape is `rename <alias-or-identifier> <new-alias>` — quote an "
                  "alias that has spaces in it"
        )
    box = _open_lockbox(session)
    facet = _locate(box, words[0])
    before = _name(facet)
    if not composing:
        facet.rename(alias=words[1])
        session.console.out.write(f"Renamed {before} to {safe(words[1])}.\n")
        _coia_hint(session, words[1])
        return 0

    _name_from_parts(facet, session, **_parts_for_rename(flags, facet.naming))
    session.console.out.write(f"Renamed {before} to {_name(facet)}.\n")
    return 0


def _coia_hint(session: Session, wanted: str) -> None:
    """What the convention would have spelled a label, offered and never required.

    A label is a person's own and heti does not tidy it. Saying what the convention would have
    made of it is how somebody learns the shape without being made to follow it — and nothing is
    said when nothing survives, because an empty suggestion helps nobody.
    """
    if matches_alias(wanted):
        return
    suggestion = normalize(wanted)
    if suggestion:
        session.console.out.write(
            f"Spelled the way COIA would, that alias is {safe(suggestion)} — a "
            f"convention, not a requirement.\n"
        )


def resolve_command(arguments: list[str], session: Session) -> int:
    """Resolve somebody's OOBI into this lockbox's contacts, and show what arrived.

    The entry starts unconfirmed and the screen says so plainly: a resolution proves key
    state and an endpoint designation, and nothing about who holds the keys.
    """
    words, flags = _flagged(arguments, "resolve", singles=("alias", "who", "role", "scope"),
                            switches=("trusted", "mine"))
    if len(words) != 1:
        raise errors.COMMAND_MALFORMED(
            cause="the shape is `resolve <url> [--alias <text>]`"
        )
    _demand_one_naming(flags, "resolve")
    box = _open_lockbox(session)
    parts = _parts_for_contact(flags, session.console)
    try:
        facet = _finish(box.add_other(oobi=words[0], alias=flags.get("alias")))
    except TypeError as failure:
        # The library refuses a non-OOBI URL through its contract door, a TypeError,
        # because its caller is a programmer. This dispatcher's caller is a person
        # typing, so the same refusal leaves through the person-facing door instead.
        raise errors.COMMAND_MALFORMED(cause=str(failure)) from failure
    if parts is not None:
        _name_from_parts(facet, session, **parts)
    owed = _inherited(facet, session, "This identifier")
    session.console.out.write(_whois_screen(facet, session.console.style))
    session.console.out.write(owed)
    session.console.out.write(
        "Resolving proves that this identifier's key events hang together and that it "
        "designated those addresses. It proves nothing about who is behind it.\n"
    )
    _ask_provenance(facet, session, trusted=flags["trusted"])
    return 0


def remember_command(arguments: list[str], session: Session) -> int:
    """Write an identifier down under a name, with nothing fetched and nothing resolved.

    The other door into the address book. `resolve` is for an identifier whose keys can
    move, where the key history is the thing worth having; this is for one that carries
    its own key, where the value somebody read out to you over the phone is already the
    whole of it (`this.i` @93zcwvcs).

    The name is the point of the act rather than an option on it, so a second word is one —
    the label as typed, exactly as before. `--who` and `--role` compose one instead, and
    either way what it buys is a name to type: a witness written down here is one
    `mint --witness` and `rotate --add` will answer to.

    This door asks where the value came from for the same reason `resolve` does, and with more
    force. A resolution at least checks a signed endpoint designation; nothing is fetched here
    at all, so how the identifier reached the person is the only evidence for it there will
    ever be (@7zqsgz78).
    """
    words, flags = _flagged(arguments, "remember", singles=("who", "role", "scope"),
                            switches=("trusted", "mine"))
    composing = _naming_given(flags)
    if composing and len(words) != 1:
        raise errors.COMMAND_MALFORMED(
            cause="a label and `--role` say different things about one entry"
        )
    if not composing and len(words) not in (1, 2):
        raise errors.COMMAND_MALFORMED(
            cause="the shape is `remember <identifier> <alias>` — quote an alias that has "
                  "spaces in it"
        )
    box = _open_lockbox(session)
    label = words[1] if len(words) == 2 else None
    parts = _parts_for_contact(flags | {"alias": label}, session.console)
    facet = box.remember(aid=words[0], alias=label)
    if parts is not None:
        _name_from_parts(facet, session, **parts)
    console = session.console
    console.out.write(_whois_screen(facet, console.style))
    console.out.write(
        "Nothing was fetched: an identifier that carries its own key has no history to "
        "learn.\n"
        f"You can name it as {_name(facet)} from now on, wherever an identifier is asked "
        f"for.\n"
    )
    _ask_provenance(facet, session, trusted=flags["trusted"])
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
    facet.confirm(ground="you compared the whole value over a channel you trust")
    _reflag(facet, session)
    console.out.write(f"Confirmed: {_name(facet)} is now marked as checked by you.\n")
    return 0


# --- flags: what a digit is doing there, and the two ways to change one by hand -----------
#
# @77q4tzd9: heti volunteers at three levels, and this is the one a person comes to on purpose.
# What it owes them is what the digit means in their own register, what would clear it named as
# a command where there is one, and the sentence the convention insists on — that an absent flag
# is not a clean bill of health.
#
# The two mutators are narrow. heti maintains five of the digits itself, so hand-editing one of
# those would put a person's answer and heti's next observation in disagreement, and the answer
# would lose. Each is refused by name, pointing at the act that really decides it.


_CLEARED_BY = {
    coia.FLAG_UNVERIFIED: "`confirm <alias>`, once you have compared the whole value with the "
                          "other party over a channel you trust",
    coia.FLAG_PAIRWISE: "nothing. An identifier minted for one relationship does not stop "
                        "being one, and a wider disclosure makes it unfit or compromised "
                        "rather than un-pairwise",
    coia.FLAG_UNFIT: "accepting the weakness it names, which is a deliberate act and never a "
                     "side effect",
    coia.FLAG_SECOND_HAND: "establishing here yourself what its first creator established "
                           "elsewhere — the same act that clears the unverified flag",
    coia.FLAG_TEST: "nothing. A test identifier does not become a production one",
    coia.FLAG_DO_NOT_USE: "`flags <alias> --clear 7`, whenever you decide otherwise",
    coia.FLAG_RETIRED: "nothing. Retirement is the end of an identifier's life, and references "
                       "made before it still resolve",
    coia.FLAG_COMPROMISED: "nothing. The answer to a compromised identifier is to stop using "
                           "it, never to check it again",
}
"""What would take each flag off, in the words a person can act on.

Several of them are terminal in the convention and the honest answer is that nothing does.
Saying so is worth more than leaving somebody to hunt for a verb that was never written."""

_BY_HAND = frozenset({coia.FLAG_PAIRWISE, coia.FLAG_SECOND_HAND, coia.FLAG_DO_NOT_USE})
"""The digits a person sets and clears themselves.

Exactly the ones heti cannot observe (@9nk9w47r): it mints no per-relationship identifiers, no
path writes an alias from somebody else's bytes, and whether to transact with a party is a
relationship decision rather than a fact about the world."""


def flags_command(arguments: list[str], session: Session) -> int:
    """What is flagged, on one entry or across the lockbox, and the two ways to change one.

    Bare, it is the maintenance view: every entry carrying something, with whose move it is —
    the shape `pending` established, because a queue nobody can act on is a queue nobody reads.
    """
    words, given = _flagged(arguments, "flags", singles=("set", "clear"),
                            switches=("accept",))
    if given.get("set") is not None and given.get("clear") is not None:
        raise errors.COMMAND_MALFORMED(
            cause="`--set` and `--clear` ask for opposite things on one line"
        )
    box = _open_lockbox(session)
    if not words:
        if (given.get("set") is not None or given.get("clear") is not None
                or given["accept"]):
            raise errors.COMMAND_MALFORMED(
                cause="`--set`, `--clear` and `--accept` change one entry, and none was named"
            )
        return _flag_listing(box, session)

    facet = _locate(box, " ".join(words))
    if given["accept"]:
        return _accepted(facet, session)
    _reflag(facet, session)
    if given.get("set") is not None:
        return _flag_changed(facet, session, given["set"], adding=True)
    if given.get("clear") is not None:
        return _flag_changed(facet, session, given["clear"], adding=False)
    return _flag_screen(facet, session)


def _carried(facet) -> str:
    """The registry digits on one entry's name, whoever put them there.

    Read off the alias rather than the stored decisions, because a partless label carries
    whatever the person typed and heti has no record of it — and because the two agree on
    everything heti composed.
    """
    alias = facet.alias
    if alias is None:
        return ""
    split = aliasing.flags_in(alias)
    return "" if split is None else split[1]


def _flag_screen(facet, session: Session) -> int:
    """One entry, and what each digit on it is doing there."""
    console = session.console
    carried = _carried(facet)
    lines = [f"{_name(facet)} — {_kind(facet)}."]
    for digit in carried:
        lines.append(f"  {digit}  {aliasing.described(digit)}")
        if digit == coia.FLAG_UNFIT:
            # A digit that says only "unfit" leaves somebody with nothing to fix, so the
            # screen names the weaknesses behind it (@4dyjv053).
            for weak in _unaccepted(facet, session):
                lines.append(f"     {judging.described(weak)}")
        cleared = _CLEARED_BY.get(digit)
        if cleared is not None:
            lines.append(f"     Cleared by {cleared}.")
    if not carried:
        lines.append("Nothing is flagged on it.")
    lines.append(
        "A flag that is absent asserts nothing: it records only that nobody set one, never "
        "that there was nothing to set."
    )
    if not facet.naming.parted and carried:
        lines.append(
            "This is a name of your own rather than one heti composed, so heti reads the "
            "flags on it and never adds or removes one by itself."
        )
    console.out.write("\n".join(lines) + "\n")
    return 0


def _flag_changed(facet, session: Session, digit: str, *, adding: bool) -> int:
    """Set or clear one flag by hand, or refuse and name the act that really decides it."""
    if len(digit) != 1 or not digit.isdigit():
        raise errors.FLAG_REFUSED(cause=f"{digit!r} is not one of the flag digits")
    if digit in coia.RESERVED_FLAGS:
        raise errors.FLAG_REFUSED(
            cause=f"{digit} is a digit the convention reserves and has not given a meaning",
        )
    if digit not in _BY_HAND:
        # heti observes this one, so a hand edit would put the person's answer and heti's next
        # observation in disagreement — and the answer would lose. The refusal carries what
        # really decides it, because a refusal that only says no sends somebody looking.
        raise errors.FLAG_NOT_YOURS(digit=digit, cleared=_CLEARED_BY[digit])
    carried = set(_carried(facet))
    carried.add(digit) if adding else carried.discard(digit)
    flags = coia.canonical_flags("".join(carried))
    named = facet.naming
    facet.rename(
        alias=aliasing.rendered(named, language=_language_of(session), flags=flags),
        who=named.who, role=named.role, scope=named.scope, reflexive=named.reflexive,
        flags=flags if named.parted else named.flags,
    )
    session.console.out.write(
        f"{'Set' if adding else 'Cleared'} flag {digit}. It is called {_name(facet)} here "
        f"from now on.\n"
    )
    return 0


def _accepted(facet, session: Session) -> int:
    """Record that somebody has decided to live with what is weak about this identifier.

    §6.4 requires clearing to be an explicit act and never a side effect, which is why it has a
    verb of its own. What is recorded is the weaknesses as they stand now: an acceptance covers
    what was accepted, and whatever turns up later sets the flag again.
    """
    outstanding = _unaccepted(facet, session)
    console = session.console
    if not outstanding:
        console.out.write(
            f"Nothing about how {_name(facet)} is built is waiting to be accepted.\n"
        )
        return 0
    already = judging.accepted_in(facet.accepted_weaknesses)
    facet.accept_weaknesses(
        record=judging.ACCEPTED_SEPARATOR.join(sorted(already | set(outstanding))),
    )
    _reflag(facet, session)
    console.out.write(
        "Accepted, so this stops being something heti asks you about:\n"
        + "\n".join(f"  {judging.described(weak)}" for weak in outstanding)
        + f"\nIt is called {_name(facet)} here from now on. Nothing about the identifier "
          f"changed — what changed is that you have decided about it.\n"
    )
    return 0


def _flag_listing(box, session: Session) -> int:
    """Every entry carrying something, and whose move each one is."""
    rows = []
    for facet in box.facets():
        _reflag(facet, session)
        carried = _carried(facet)
        if carried:
            rows.append((_name(facet), _next_move(carried)))
    if not rows:
        session.console.out.write("Nothing in this lockbox is flagged.\n")
        return 0
    _listing(session.console, rows)
    return 0


_NEXT_MOVE = {
    coia.FLAG_UNVERIFIED: "confirm, or leave it",
    coia.FLAG_UNFIT: "strengthen it, or `flags <alias> --accept`",
}
"""The two flags that are work waiting to be done, and what the work is.

Every other digit is a fact about an identifier rather than a chore — a test identifier stays
one, retirement is the end of a life, and the answer to compromise is to stop using the thing.
A maintenance view that invented a task for those would be a list nobody could ever finish."""


def _next_move(carried: str) -> str:
    """What the most serious flag on an entry asks somebody to do, in a few words.

    The most serious, because the digits are sorted descending and a row has one column for
    this — and because a person working through a list acts on the worst thing first.
    """
    return _NEXT_MOVE.get(carried[0], "nothing to do — it is a fact about the identifier")


def _flagged_count(box) -> int:
    """How many entries in this lockbox carry a flag."""
    return sum(1 for facet in box.facets() if _carried(facet))


def _worth_noticing(session: Session) -> None:
    """One line on the way into a lockbox, and silence when nothing is flagged (@77q4tzd9).

    The same terms as @3k0l2kdk's in-flight count, and for the same reason: somebody opening a
    lockbox wants to know what is waiting for them, and a line that speaks when there is nothing
    is a line they learn to skip. `create` does not carry it — a lockbox made a moment ago holds
    nothing, so it could only ever be silent.
    """
    count = _flagged_count(session.lockbox)
    if not count:
        return
    entries = "1 entry" if count == 1 else f"{count} entries"
    session.console.out.write(
        f"{entries} here {'carries' if count == 1 else 'carry'} a flag. Type `flags` to see "
        f"what they mean and what would clear them.\n"
    )


def _warn_about_flags(facet, session: Session) -> None:
    """Say what the other party's name is warning about, at the moment it matters (@77q4tzd9).

    **This changes what the screen says and never what heti does**, which is the bound the node
    puts on this level and the line the whole design runs closest to. A flag is a reminder to a
    human; the day one decides an outcome is the day a nickname has become an input to evidence,
    which @9z0gf872's quarantine exists to make structurally impossible.

    Silent where there is nothing to say, because a warning that fires on everything is one
    nobody reads.
    """
    carried = _carried(facet)
    if not carried:
        return
    lines = [f"Note that {_name(facet)} carries a flag:"]
    lines += [f"  {digit}  {aliasing.described(digit)}" for digit in carried]
    lines.append("That is a reminder rather than a verdict, and it changed nothing about what "
                 "just happened.")
    session.console.out.write("\n".join(lines) + "\n")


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
    if not facet.oobis:
        # Refused before the key state is read, because an entry written down rather than
        # resolved has neither: reading the sequence number first would fail on the wrong
        # fact, and this is the one the person can do something about (@93zcwvcs).
        raise produce_errors.NO_OOBI(aid=facet.aid)
    before = facet.key_state.sn
    try:
        after = _finish(facet.refresh()).sn
    except BakoboError as failure:
        if is_exactly(failure.code, produce_errors.DUPLICITY.code):
            # Duplicity is a finding about the CONTROLLER rather than a problem with the
            # request — `OtherFacet.refresh` says so itself — and that settled position is what
            # licenses writing a digit nothing can clear (@9nk9w47r). The refusal still goes
            # through: what changes is that the finding is still on the entry tomorrow.
            _observed(facet, session, coia.FLAG_COMPROMISED)
        raise
    if facet.key_state.abandoned:
        _observed(facet, session, coia.FLAG_RETIRED)
    # After the refresh rather than before it: a rotation can change the witness set, and a
    # witness that has declared since the last look is exactly what a refresh is for.
    owed = _inherited(facet, session, "That identifier")
    moved = (f"sequence number {before} → {after}" if after != before
             else f"sequence number unchanged at {after}")
    session.console.out.write(
        f"Refreshed {_name(facet)}: {moved}.\n"
        "A refresh never changes whether the entry is confirmed: that records who is "
        "behind the identifier, not where it lives.\n"
    )
    session.console.out.write(owed)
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
    _warn_about_flags(recipient, session)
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


def _contributor(session: Session):
    """The identifier of mine doing the act: the acting one, or, when acting for a multisig,
    the member contributing to it (@6z382ntl). Only for proposing a NEW group, which is an act
    of the member alone; an act on an existing group goes through `_ceremony`."""
    active = session.active
    return active.member if isinstance(active, produce.Membership) else active


class _Ceremony:
    """review / join / assemble through whichever capacity is acting. Acting for a multisig, the
    membership refuses an artifact about any other group, so the screen's `Acting as` and the
    group the signature goes on can never differ (Copilot on bakobo/heti#34)."""

    def __init__(self, active):
        self.active = active

    def review_group(self, *, proposal):
        if isinstance(self.active, produce.Membership):
            return self.active.review(proposal=proposal)
        return self.active.review_group(proposal=proposal)

    def join_group(self, *, proposal):
        if isinstance(self.active, produce.Membership):
            return self.active.join(proposal=proposal)
        return self.active.join_group(proposal=proposal)

    async def assemble_group(self, *, proposal, signatures, alias=None):
        if isinstance(self.active, produce.Membership):
            return await self.active.assemble(proposal=proposal, signatures=signatures,
                                              alias=alias)
        return await self.active.assemble_group(proposal=proposal, signatures=signatures,
                                                alias=alias)


def _ceremony(session: Session) -> _Ceremony:
    return _Ceremony(session.active)


def _granting_facet(session: Session, *, verb: str):
    """The acting identifier, refused when signing as it is not something heti can do."""
    facet = session.active
    if isinstance(facet, produce.Membership):
        raise errors.GROUP_SIGNING_UNBUILT(alias=session.acting(), verb=verb)
    return facet


def _by_alias(box) -> dict:
    """Every alias this lockbox knows, to the identifier behind it — what `<@alias>` resolves.

    Built here rather than inside the wizard so that module never reaches into a lockbox and
    stays a pure function of (schema, answers), which is what makes it testable without one.
    """
    return {safe(facet.alias): facet.aid for facet in box.facets() if facet.alias}


def _reviewed(console, name: str, entry, attributes: dict, *, proposing: bool = False) -> bool:
    """Show what is about to be committed, and ask once. Blank abandons.

    Nothing has anchored yet — `Registry.issue` validates before it writes anything — so this is
    where a wrong answer costs nothing, which is a better answer than an undo. It is the same
    role `multisig review` plays: the surface a person consents on, showing what they are
    consenting to rather than asking them to remember it.
    """
    doing, asking = (("propose issuing", "Propose this?") if proposing
                     else ("issue", "Issue this?"))
    console.out.write(f"About to {doing} under {_schema_name(entry)}, as {name}:\n")
    if not attributes:
        console.out.write("  (nothing — the schema declares no fields, or none were given)\n")
    for field, value in attributes.items():
        console.out.write(f"  {safe(field)}: {_shown_value(value)}\n")
    return bool(console.ask(f"{asking} (blank abandons) "))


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
    return _alone(session.active, session.acting(), verb=verb, ceremony=ceremony)


def _alone(facet, name: str, *, verb: str, ceremony: str):
    """One identifier, refused when it is a multisig — wherever the verb found it.

    Split out of `_single_signer` because two of the verbs that must refuse take their target
    on the line rather than from the session (`rotate <alias>`, `abandon <alias>`), and both of
    them reached keripy and raised an uncaught exception before this existed: measured
    2026-08-18, `rotate` on a multisig raised ``AttributeError`` out of ``_demand_committed``
    and `abandon` raised ``TypeError`` out of ``BaseHab.rotate``. A traceback is not a refusal.
    """
    group = facet.group if isinstance(facet, produce.Membership) else facet
    if isinstance(group, produce.GroupFacet):
        others = len(group.members) - 1
        raise errors.NEEDS_THE_CEREMONY(
            alias=name,
            others=f"{others} other " + ("person" if others == 1 else "people"),
            verb=verb, ceremony=ceremony,
        )
    return facet


def _multisig_only(facet, name: str, *, verb: str, alone: str):
    """The mirror: one identifier, refused when this party holds it by itself.

    A ceremony over an identifier nobody else holds has nobody to circulate a proposal to, so
    the act is relocated back to the verb that performs it outright — the same courtesy
    `_alone` extends in the other direction.
    """
    if not isinstance(facet, produce.Membership):
        raise errors.NOT_A_MULTISIG(alias=name, verb=verb, alone=alone)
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

    The expand affordance, for credentials: the full SAID on its whois line, the parties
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


def temp_witness_command(arguments: list[str], session: Session) -> int:
    """Stand a real witness up for the length of this session, and say what it is not.

    The command exists because `mint` refuses a designated witness with no known endpoint
    (@6rhk39t8), so before it there was nothing in a fresh session to point a first identifier
    at, and the capability to stand one up was present but reachable only by running the whole
    demo (@0xdmh6tv). The witnesses are keripy's own — real HTTP, real receipts, real escrow —
    and they run inside this process on a thread of their own (:mod:`heti.tui.throwaway`).

    **The screen's job is honesty.** This is not a deployment and must not read as one: a
    designation is permanent, so what a person is being handed is an address plus the fact
    that anything minted against it is bound for good to something that will not exist
    tomorrow. Both are said every time, including on a repeat, because the warning is what
    makes the address safe to use rather than a decoration on the first printing of it.

    No lockbox is needed and none is asked for: standing a witness up is not an act performed
    in any capacity, and a person who has not created a lockbox yet is exactly who this is
    for. Typing it twice hands back the one already serving rather than standing up a second —
    a session that stranded a witness per typed line would leak ports and identifiers, and
    somebody retyping a command wants the address again rather than a refusal.
    """
    _no_arguments(arguments, "temp-witness")
    if session.witness is None:
        opening = ("A temporary witness is serving. It lives inside this session and dies "
                   "when this session ends.")
        session.witness = throwaway.Witness().start()
    else:
        opening = "The temporary witness this session stood up is already serving."
    style = session.console.style
    session.console.out.write(
        f"{opening}\n"
        f"{style.label('Its address, on a line of its own:')}\n"
        f"{session.witness.oobi}\n"
        "This is not a deployment. Designating a witness is a permanent act, so an "
        "identifier minted against this one is bound for the rest of its life to something "
        "that will not exist tomorrow, and only a rotation this witness receipts while it is "
        "still alive can move it.\n"
        "Learn where it lives with `witness <that address>`, then name what that prints to "
        "`mint --witness <identifier> --toad 1`.\n"
    )
    return 0


def witness_command(arguments: list[str], session: Session) -> int:
    """Learn where a witness lives, and show which witness that turned out to be.

    An address and a designation are different things, and this is only the first: heti
    accepts an endpoint because the witness signed for it, and designating that witness is
    a separate, permanent act performed by `mint` or `rotate` (@6rhk39t8). So the screen
    ends at the identifier, printed whole under a label, and says where to name it next.
    A witness learned from a URL has no row anywhere for the eye to tie back to, so unlike
    the `whois` screens (@52lcyt3r) this one carries the value itself rather than a whois
    line.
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

    heti the LIBRARY has no witness posture of its own and computes no threshold (@0wrjurj0);
    the application may and should default, and here it does — from **this lockbox's own copy**
    of the settings, taken when it was created (@7trt3us8). Nothing else is ever consulted: the
    machine's application config is a template for new lockboxes, not a fallback for this one.

    Three ways to state a posture, and no fourth. ``--witness`` names a set outright and wins
    over everything; ``--no-witnesses`` says none on purpose; silence takes the lockbox's
    standing set, or — where there is none, which is every lockbox made before this existed —
    designates nobody, exactly as it always did. The two flags together are a contradiction and
    are refused rather than ordered.

    Resolution of the standing set is **lazy, and happens here**, so ``create`` stays offline:
    the settings list witnesses by address, and an address becomes a designation only at the
    moment somebody mints against it.

    A witness named on the LINE is named by an alias or an identifier this lockbox already
    knows, never by a URL; a delegator must be somebody this lockbox holds an entry for,
    because keripy answers a delegator that is not an AID with a ``ValidationError`` rather
    than anything heti could render.
    """
    # The line is read before the session is consulted, the way every V1a verb reads it:
    # a shape nobody could act on is refused whether or not a lockbox is open.
    words, flags = _flagged(arguments, "mint", singles=("alias", "toad", "delegator",
                                                        "role", "scope"),
                            repeated=("witness",),
                            switches=("do-not-delegate", "no-witnesses", "test"))
    if words:
        raise errors.COMMAND_MALFORMED(
            cause=f"mint takes flags only, and {words[0]} is not one"
        )
    _demand_one_naming(flags, "mint")
    if flags["no-witnesses"] and flags["witness"]:
        raise errors.COMMAND_MALFORMED(
            cause="`--no-witnesses` and `--witness` say opposite things on one line"
        )
    stated = None if flags.get("toad") is None else _whole(flags["toad"])
    box = _open_lockbox(session)
    designated, threshold, standing = _posture(box, flags, stated)
    delegator = (None if flags.get("delegator") is None
                 else _locate(box, flags["delegator"]).aid)
    console = session.console
    # Asked before the identifier is derived, because deriving is permanent: a person who
    # answers a question they did not expect and then changes their mind should not be left
    # with an identifier they never meant to make.
    parts = _parts_for_mint(flags, console)
    recovery = _recovery_for_act(session)
    try:
        facet = _finish(box.mint(witnesses=designated, toad=threshold,
                                 alias=flags.get("alias"), delegator=delegator,
                                 do_not_delegate=flags["do-not-delegate"], recovery=recovery))
    except TypeError as failure:
        raise errors.COMMAND_MALFORMED(cause=str(failure)) from failure
    session.recovery = recovery
    if parts is not None:
        _name_from_parts(facet, session, **parts)
    # Asked of the witnesses the mint actually designated rather than of the identifier, because
    # the identifier's key state says the same thing and this is the set the person just chose.
    inherited = box.inherited(witnesses=designated)
    laboratory = produce.TESTNET in inherited.tags
    if flags["test"] or laboratory:
        _observed(facet, session, coia.FLAG_TEST)

    console.out.write(_whois_screen(facet, console.style))
    if laboratory:
        console.out.write(_laboratory(inherited, "This identifier"))
    if (flags["test"] or laboratory) and not facet.naming.parted:
        # A label heti did not compose has nowhere to carry a digit, and somebody who is owed
        # one should hear that rather than notice later that it never appeared.
        because = ("You said `--test`" if flags["test"]
                   else "That witness says it is laboratory infrastructure")
        console.out.write(
            f"{because}, and there is nowhere on that name to say so: heti writes "
            "flags onto the aliases it composed, and this one is a label of your own. "
            "`rename` with `--role` gives it parts, and the flag goes on with them.\n"
        )
    if standing is not None:
        # Nothing on the line said which witnesses these are, so the screen has to. A posture
        # that arrived from a file and was never named is the silent default @0wrjurj0 is
        # about, and saying it once per mint is what keeps it a decision on the record.
        console.out.write(
            f"I designated what this lockbox's own settings name: {_set_worded(standing)}.\n"
            f"Nothing on the line said so, and those settings are at "
            f"{safe(configuring.lockbox_file(box.path))}. `--witness` designates a set of "
            f"your own instead, and `--no-witnesses` mints with none.\n"
        )
    if flags["no-witnesses"]:
        console.out.write(
            "You said `--no-witnesses`, so this identifier designates none, and this "
            "lockbox's standing set was not used. Nobody can reach it without being handed "
            "its key history, and only a rotation can give it witnesses later.\n"
        )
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
    facet = _mine(box, query, acting=session.active)
    wanted = getattr(facet, "group", facet).key_state.witness_threshold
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
    facet = _mine(box, query, acting=session.active)
    _alone(facet, _name(facet), verb="rotating its keys",
           ceremony=f"multisig rotate {_name(facet)} <file>")
    recovery = _recovery_for_act(session)
    state = _finish(facet.rotate(
        cuts=[_designated(box, given) for given in flags["cut"]],
        adds=[_designated(box, given) for given in flags["add"]],
        toad=stated,
        recovery=recovery,
    ))
    session.recovery = recovery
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
    facet = _mine(box, query, acting=session.active)
    if isinstance(facet, produce.Membership):
        # Not a NEEDS_THE_CEREMONY: there is no ceremony to name. Abandoning a multisig would be
        # a rotation to no next keys at all, and `multisig rotate` refuses that by name because
        # abandonment is a one-way door that gets its own verb — which for a multisig is
        # unbuilt (tick `2qbd`, and the gap ticked with it). Before this guard the line reached
        # keripy and raised `TypeError: BaseHab.rotate() got an unexpected keyword argument
        # 'ncount'`, measured 2026-08-18.
        raise errors.GROUP_SIGNING_UNBUILT(alias=_name(facet),
                                           verb="abandoning an identifier")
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
    recovery = _recovery_for_act(session)
    ended = _finish(facet.abandon(recovery=recovery))
    session.recovery = recovery
    _observed(facet, session, coia.FLAG_RETIRED)
    console.out.write(
        f"Abandoned {name} at sequence number {ended.sn}.\n"
        "It can still sign, and every verifier now sees an identifier whose history "
        "ended there.\n"
    )
    if _name(facet) != name:
        # The alias says it too now, which is the point: heti reads the abandonment fresh off
        # the key state every time, and nowhere the name travels to can do that (@9nk9w47r).
        console.out.write(
            f"It is called {_name(facet)} here from now on, so the name says so wherever "
            f"you paste it.\n"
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
    facet = _mine(box, query, acting=session.active)
    if isinstance(facet, produce.Membership):
        # The delegator half of a group's delegation is unbuilt (tick 3z26).
        raise errors.GROUP_SIGNING_UNBUILT(alias=_name(facet), verb="requesting a delegation")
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
    approval = _finish(_granting_facet(session, verb="approving a delegation").approve(
        request=_read_bytes(source)))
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
    facet = _mine(box, query, acting=session.active)
    if isinstance(facet, produce.Membership):
        # The delegator half of a group's delegation is unbuilt (tick 3z26).
        raise errors.GROUP_SIGNING_UNBUILT(alias=_name(facet), verb="accepting a delegation")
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
    produce_pending.MULTISIG_ROTATION: "its members' signatures on a key change",
    produce_pending.MULTISIG_ANCHOR: "its members' signatures on a credential act",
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
            # Every act named and nothing else: an echoed argument is capped at 80 characters
            # by the error registry, and a list that ran over would be ellipsized mid-word —
            # which is how this was first written, and how it was caught.
            cause="propose, review, join, assemble, rotate, registry, issue, revoke, grant"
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
    # ~6viq: the group alias is a bare positional, so a group is the one identifier kind
    # heti never composes a name for -- and so the one that can carry no flag it maintains.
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
    proposal = _contributor(session).propose_group(
        members=[_member(box, given) for given in flags["member"]],
        isith=signing, nsith=rotating, witnesses=designated, toad=stated,
        delegator=delegator,
    )
    described = _contributor(session).review_group(proposal=proposal)
    written = _write_bytes(path, proposal, force=flags["force"])
    box.facet(aid=described.gid).rename(alias=alias)

    console = session.console
    console.out.write(
        f"Acting as {acting}.\n"
        + _proposal_screen(box, described, acting, console.style)
        + f"Wrote {written} bytes to {path}.\n"
        + f"It is called {safe(alias)} here from now on, and `contacts` lists it while "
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
    described = _ceremony(session).review_group(proposal=_read_bytes(path))
    console = session.console
    console.out.write(_SCREENS[type(described)](box, described, acting, console.style))
    console.out.write(_next_step(described, acting, path))
    return 0


def _next_step(described, acting: str, path: str) -> str:
    """What the reader can do about what they just read — or nothing, where nothing is honest.

    Three answers and one rule. A reader the artifact does not name is told there is nothing
    here for them to sign; a configuration whose members have moved offers no next step at all,
    because joining refuses it and naming a command that will be refused is worse than silence
    (`@9m5urzxh`); everything else names the one command that signs.
    """
    if not described.is_mine:
        return _NOT_YOURS[type(described)]
    if any(member.moved for member in getattr(described, "members", ())):
        return ""
    return _JOINING[type(described)].format(acting=acting, path=path)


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
    signature = _ceremony(session).join_group(proposal=proposal)
    written = _write_bytes(target, signature, force=flags["force"])
    described = _ceremony(session).review_group(proposal=proposal)

    console = session.console
    label, sentence, tail = _SIGNED[type(described)]
    console.out.write(
        f"Acting as {acting}.\n"
        + sentence.format(acting=acting) + "\n"
        + "\n".join(_identifier_lines(label, _subject(described), console.style)) + "\n"
        + f"Wrote {written} bytes to {target}.\n"
        + "Send that file to whoever is assembling — any member can, with `multisig "
          "assemble <alias> <proposal-file> <signature-file>...`.\n"
        + tail
    )
    return 0


def _multisig_assemble(arguments: list[str], session: Session) -> int:
    """Fold the members' signatures in, and report honestly what is still owed.

    An incomplete assembly is the normal outcome of a multi-step ceremony rather than a
    failure, so it answers with status 0 and says what it is waiting for. Whether the
    identifier is complete is asked of the store and never of heti's own arithmetic; what the
    files carry is a separate question, and the screen says which is which.
    """
    words, flags = _flagged(arguments, "multisig assemble", singles=("out",),
                            switches=("force",))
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
    described = _ceremony(session).review_group(proposal=proposal)
    _demand_destination(described, flags.get("out"))
    outcome = _finish(_ceremony(session).assemble_group(
        proposal=proposal, signatures=signatures, alias=alias,
    ))
    if isinstance(outcome, produce.Membership):  # a key event's ceremony: report the group
        outcome = outcome.group
    console = session.console
    console.out.write(f"Acting as {acting}.\n")
    if flags.get("out") is not None:
        written = _write_bytes(flags["out"], outcome.grant, force=flags["force"])
        console.out.write(f"Wrote {written} bytes to {safe(flags['out'])}.\n")
    _ASSEMBLED[type(described)](box, session, described, outcome, alias, signatures)
    return 0


def _demand_destination(described, out: str | None) -> None:
    """`--out` belongs to exactly the one kind whose product leaves this lockbox.

    Four of the five ceremonies land in the store — an identifier, a registry, a credential, a
    revocation — and have nothing to write anywhere. A grant lands nowhere at all until somebody
    sends it, so it has to be written or the work is unreachable. Both directions refuse rather
    than shrug: a silently ignored flag is a person believing a file exists, and a grant assembled
    into nowhere is a person believing the ceremony is finished.
    """
    wanted = type(described) is produce_grouping.GroupGrant
    if wanted and out is None:
        raise errors.COMMAND_MALFORMED(
            cause="add `--out <file>`: a grant is the one act whose result leaves here"
        )
    if out is not None and not wanted:
        raise errors.COMMAND_MALFORMED(
            cause="`--out` is for a grant; this act is recorded in this lockbox"
        )


def _assembled_inception(box, session, described, group, alias, signatures) -> None:
    """A group that either exists now or is still collecting signatures for its inception."""
    console, style = session.console, session.console.style
    if group.complete:
        console.out.write(
            f"{safe(alias)} is complete: its members' signatures met the threshold its "
            f"configuration set, and it can act now.\n"
            + "\n".join(_identifier_lines("The identifier it is:", described.gid, style))
            + "\n"
        )
        return

    console.out.write(
        f"{safe(alias)} is not complete yet, which is the normal way through a ceremony "
        f"rather than a failure.\n"
        + "\n".join(_identifier_lines(
            "The identifier it will be, once enough of its members have signed:",
            described.gid, style)) + "\n"
    )
    _tally(session, described, signatures, "Its configuration takes")


def _tally(session, described, signatures, opening: str) -> None:
    """What the configuration asks for, what is in hand, and which member each signature is.

    Who signed is read out of the ARTIFACTS rather than out of the store, and the sentence says
    so: the store answers whether the act landed, and only the files can answer whose
    endorsement is in this pile. This party's own signature is in neither — deriving is what
    signs — so it comes from the member the read model marks as this one.
    """
    console, style = session.console, session.console.style
    roster = [member.aid for member in described.members]
    signed = ({described.proposer}
              | {member.aid for member in described.members if member.is_me}
              | {_ceremony(session).review_group(proposal=each).proposer for each in signatures})
    signed &= set(roster)
    console.out.write(
        f"{opening} {_threshold_words(described.threshold, len(roster))}, and "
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


# --- the four acts a ceremony can be about, beyond an inception ------------------------------
#
# `propose` is the one verb that differs per kind, because only the configuration does — which is
# why there are four commands here and no fourth copy of review, join or assemble. Each takes
# what its single-signer counterpart takes plus the file the proposal is written to, file last:
# `rotate` names its target because `rotate <alias>` does, and the other three act as the
# identifier `use` chose because `registry create`, `issue` and `revoke` do — and because the
# refusal that sends a person here is printed while they are already acting as the group.


def _multisig_rotate(arguments: list[str], session: Session) -> int:
    """Propose a change to who holds a multisig identifier, including a departure.

    Silence means "as before", exactly as `rotate` means it: every flag omitted carries the
    roster, both thresholds and the whole witness designation forward untouched, and never
    becomes anything heti would have chosen (@0wrjurj0).

    `--departing` is the cooperative case, and it needs weights. A leaver's key goes into the
    signing list at weight 0 — which is what exposes their own commitment on the way out while
    leaving them no authority — and weight 0 has no m-of-n form. The library answers a departure
    without weights with a ``TypeError``, which is right for a programmer and would reach a
    person as a traceback, so the line is judged here (`_whole`'s precedent).
    """
    words, flags = _flagged(arguments, "multisig rotate",
                            singles=("threshold", "next-threshold", "toad"),
                            repeated=("member", "departing", "cut", "add"),
                            switches=("force",))
    if len(words) != 2:
        raise errors.COMMAND_MALFORMED(
            cause="the shape is `multisig rotate <alias> <file>`, with the members and the "
                  "thresholds as flags"
        )
    query, path = words
    signing = None if flags.get("threshold") is None else _threshold(flags["threshold"])
    rotating = (None if flags.get("next-threshold") is None
                else _threshold(flags["next-threshold"]))
    if flags["departing"] and not isinstance(signing, list):
        raise errors.COMMAND_MALFORMED(
            cause="a member leaving carries no weight, and there is no way to say that with a "
                  "count — so `--departing` takes one weight per remaining member, like "
                  "`--threshold 1/2,1/2`"
        )
    stated = None if flags.get("toad") is None else _whole(flags["toad"])
    box = _open_lockbox(session)
    held = _mine(box, query, acting=session.active)
    facet = _multisig_only(held, _name(held),
                           verb="changing its keys", alone="rotate")
    name = _name(facet)
    # Before anything is derived, for `multisig propose`'s reason: deriving signs, the store
    # keeps the signature, and a mistyped path must cost the refusal and nothing else.
    _free(path, force=flags["force"])
    proposal = facet.propose_rotation(
        members=[_member(box, given) for given in flags["member"]] or None,
        isith=signing, nsith=rotating,
        departing=[_member(box, given) for given in flags["departing"]] or None,
        cuts=[_designated(box, given) for given in flags["cut"]] or None,
        adds=[_designated(box, given) for given in flags["add"]] or None,
        toad=stated,
    )
    described = facet.review(proposal=proposal)
    written = _write_bytes(path, proposal, force=flags["force"])

    console = session.console
    console.out.write(
        f"Acting as {name}.\n"
        + _rotation_screen(box, described, name, console.style)
        + f"Wrote {written} bytes to {path}.\n"
        + "Send that file to every other member. Each of them answers with `multisig join`, "
          f"and any member folds the answers in with `multisig assemble {name} "
          f"<rotation-file> <signature-file>...`.\n"
    )
    return 0


def _multisig_registry(arguments: list[str], session: Session) -> int:
    """The registry acts of the ceremony. One so far, named rather than guessed at."""
    if not arguments or arguments[0] not in _MULTISIG_REGISTRY:
        given = arguments[0] if arguments else "nothing"
        raise errors.COMMAND_MALFORMED(
            cause=f"the shape is `multisig registry create <file>`, and {given} is not one of "
                  f"its acts"
        )
    return _MULTISIG_REGISTRY[arguments[0]](arguments[1:], session)


def _multisig_registry_create(arguments: list[str], session: Session) -> int:
    """Propose opening a registry under the multisig identifier being acted as.

    No `--nonce` and no `--stamp`, deliberately. Both are inside the registry's identifier by the
    spec's own field order, so two members cannot arrive at one registry by agreeing a nonce —
    they arrive by signing one proposal (`@69r2r86e`). Exposing either would offer a person a
    ritual that does not work.
    """
    words, flags = _flagged(arguments, "multisig registry create", singles=("alias",),
                            switches=("force",))
    if len(words) != 1:
        raise errors.COMMAND_MALFORMED(
            cause="the shape is `multisig registry create <file>`, with the name as a flag"
        )
    path = words[0]
    box = _open_lockbox(session)
    acting = session.acting()
    facet = _multisig_only(session.active, acting, verb="creating a registry",
                           alone="registry create")
    _free(path, force=flags["force"])
    proposal = facet.propose_registry(alias=flags.get("alias"))
    described = facet.review(proposal=proposal)
    written = _write_bytes(path, proposal, force=flags["force"])

    console = session.console
    console.out.write(
        f"Acting as {acting}.\n"
        + _registry_screen(box, described, acting, console.style)
        + f"Wrote {written} bytes to {path}.\n"
        + _circulate(acting)
    )
    return 0


def _multisig_issue(arguments: list[str], session: Session) -> int:
    """Propose issuing a credential jointly, under a schema this lockbox holds.

    `issue`'s screen with one word changed and one thing added: the answers are shown before
    anything is written, and what is written is a proposal rather than an issuance, because the
    other members have to read it before the group's name goes on anything.
    """
    words, flags = _flagged(arguments, "multisig issue", singles=("registry", "to"),
                            switches=("force",))
    if len(words) != 2:
        raise errors.COMMAND_MALFORMED(
            cause="the shape is `multisig issue <schema> <file>`, with the registry and the "
                  "issuee as flags"
        )
    query, path = words
    box = _open_lockbox(session)
    acting = session.acting()
    facet = _multisig_only(session.active, acting, verb="issuing a credential", alone="issue")
    entry = _schema_answering(box, query)
    if not entry.known:
        raise produce_errors.UNKNOWN_SCHEMA(said=entry.said)
    registry = _issuing_registry(facet, acting, flags.get("registry"))
    issuee = None if flags.get("to") is None else _locate(box, flags["to"]).aid
    session.console.out.write(f"Acting as {acting}.\n")
    attributes = wizard.asked(
        wizard.Ask(console=session.console, acting=facet.group.aid, contacts=_by_alias(box)),
        entry.shape,
    )
    if not _reviewed(session.console, acting, entry, attributes, proposing=True):
        session.console.out.write("Nothing was proposed, and nothing was written down.\n")
        return 0
    _free(path, force=flags["force"])
    proposal = registry.propose_issuance(schema=entry.said, attributes=attributes,
                                         issuee=issuee)
    described = facet.review(proposal=proposal)
    written = _write_bytes(path, proposal, force=flags["force"])

    console = session.console
    console.out.write(
        _issuance_screen(box, described, acting, console.style)
        + f"Wrote {written} bytes to {path}.\n"
        + _circulate(acting)
    )
    return 0


def _multisig_revoke(arguments: list[str], session: Session) -> int:
    """Propose taking back a credential the group issued, addressed by its whole SAID."""
    words, flags = _flagged(arguments, "multisig revoke", singles=("registry",),
                            switches=("force",))
    if len(words) != 2:
        raise errors.COMMAND_MALFORMED(
            cause="the shape is `multisig revoke <said> <file>`, with the registry as a flag"
        )
    query, path = words
    box = _open_lockbox(session)
    acting = session.acting()
    facet = _multisig_only(session.active, acting, verb="revoking a credential", alone="revoke")
    registry = _issuing_registry(facet, acting, flags.get("registry"))
    _free(path, force=flags["force"])
    proposal = registry.propose_revocation(said=query)
    described = facet.review(proposal=proposal)
    written = _write_bytes(path, proposal, force=flags["force"])

    console = session.console
    console.out.write(
        f"Acting as {acting}.\n"
        + _revocation_screen(box, described, acting, console.style)
        + f"Wrote {written} bytes to {path}.\n"
        + _circulate(acting)
    )
    return 0


def _multisig_grant(arguments: list[str], session: Session) -> int:
    """Propose handing a credential this group issued to somebody outside it.

    `grant`'s screen with one word changed, for `multisig issue`'s reason: what is written is a
    proposal rather than a grant, because a grant carries the group's endorsement ON THE MESSAGE
    and one member's is not the group's. The single-signer verb takes exactly these words.
    """
    words, flags = _flagged(arguments, "multisig grant", singles=("to",), switches=("force",))
    if len(words) != 2:
        raise errors.COMMAND_MALFORMED(
            cause="the shape is `multisig grant <said> --to <alias> <file>`"
        )
    query, path = words
    if flags.get("to") is None:
        raise errors.COMMAND_MALFORMED(
            cause="a grant is handed to somebody, and `--to <alias>` is who"
        )
    box = _open_lockbox(session)
    acting = session.acting()
    facet = _multisig_only(session.active, acting, verb="handing a credential over",
                           alone="grant")
    recipient = _locate(box, flags["to"])
    _free(path, force=flags["force"])
    proposal = facet.propose_grant(recipient=recipient.aid, said=query)
    described = facet.review(proposal=proposal)
    written = _write_bytes(path, proposal, force=flags["force"])

    console = session.console
    console.out.write(
        f"Acting as {acting}.\n"
        + _grant_screen(box, described, acting, console.style)
        + f"Wrote {written} bytes to {path}.\n"
        + _circulate(acting)
    )
    return 0


def _grant_screen(box, described, acting: str, style: Style) -> str:
    """One proposed handover, whole: the credential, and the party who would end up holding it.

    The recipient is the whole of what is new here — the credential was attested when it was
    issued, and what this asks is whether the group's name goes on letting THAT party hold it —
    so it leads, and the credential follows for a member who wants to read what they are handing
    over rather than remember it.
    """
    named = _identifier_named(box, described.gid)
    lines = [
        f"A multisig grant, under {named}.",
        f"Signing it puts {named}'s name to handing the credential below to "
        f"{_party(box, described.recipient, style)} — jointly, so it is your word as much as "
        f"anybody's. Reading this commits you to nothing; joining is what signs.",
        "",
    ]
    lines += _credential_lines(box, described, style, label="The credential this would hand over:")
    lines.append("")
    endorsed = len(described.signed)
    lines.append(
        f"{endorsed} of {named}'s members {'has' if endorsed == 1 else 'have'} endorsed this "
        f"copy. heti moves nothing between parties: once enough of you have, somebody sends the "
        f"assembled file and the other party takes it up with `admit`."
    )
    return "\n".join(lines) + "\n"


def _assembled_grant(box, session, described, conveyed, alias, signatures) -> None:
    """A grant that either is ready to send now or is still owed endorsements.

    The one reporter whose "did it land" question is not asked of a store, because a grant lands
    nowhere at all: the library asks the consume half whether a recipient would accept the
    signatures in hand, which is the same check the recipient runs.
    """
    console = session.console
    named = _identifier_named(box, described.gid)
    if not conveyed.complete:
        console.out.write(
            f"That grant cannot be sent yet: it carries {len(conveyed.signed)} of {named}'s "
            f"members' endorsements, and a recipient would refuse it.\n"
            "Assembling again with more signature files is how you resume; there is no "
            "separate command for it.\n"
        )
        return
    console.out.write(
        f"{named} is handing that credential to "
        f"{_party(box, described.recipient, console.style)}, and the file is ready to send.\n"
        "heti does not move it for you: send it however you already reach them, and they take "
        "it up with `admit`.\n"
    )


def _assembled_rotation(box, session, described, group, alias, signatures) -> None:
    """A key change that either is in the identifier's history now or is still owed signatures.

    Whether it landed is asked of the STORE — the key history's own position — and never of
    heti's arithmetic about how many artifacts were folded.
    """
    console = session.console
    if not _landed(box, described):
        console.out.write(
            f"{safe(alias)} has not changed its keys yet, which is the normal way through a "
            f"ceremony rather than a failure.\n"
        )
        _tally(session, described, signatures, "The change it proposes takes")
        return
    console.out.write(
        f"{safe(alias)} has moved to key event {described.sn}: its members' signatures met the "
        f"threshold its configuration set.\n"
    )
    if described.departing:
        # Everything about consent stops here, and the sentence says so rather than letting a
        # reader carry the artifact's own fact forward into the key history (tick `7qgq`).
        console.out.write(
            "From here its key history shows that those members were removed, and it cannot "
            "show more than that: the accepted event is the same whether they signed it or "
            "not, and the signatures that told the two apart are not kept.\n"
        )


def _assembled_registry(box, session, described, registry, alias, signatures) -> None:
    """A registry that is open under the group now, or an anchor still short of signatures."""
    console = session.console
    named = _identifier_named(box, described.gid)
    if not _landed(box, described):
        console.out.write(
            f"That registry is not open yet: the entry that anchors it into {named}'s key "
            f"history still needs its members' signatures.\n"
            "Assembling again with more signature files is how you resume; there is no "
            "separate command for it.\n"
        )
        return
    console.out.write(f"{named} owns a new registry, and can issue credentials in it.\n")
    _listing(console, [(_registry_name(registry), render_pill(registry.regid))])


def _assembled_issuance(box, session, described, issuance, alias, signatures) -> None:
    """A credential the group has issued jointly, shown as `issue` shows one.

    Rendered from the ARTIFACT rather than from the retained row, which is not an oversight now
    that a joint issuance is retained (@8qjtuw68): the acting identifier may be the member rather
    than the group, and a screen that read the group's listing would be reaching past the
    capacity the act was performed in. What the screen says about retention names the identifier
    the copy is under, because that is the one thing a person cannot see from where they stand.
    """
    console = session.console
    named = _identifier_named(box, described.gid)
    if not _landed(box, described):
        console.out.write(
            f"Nothing is issued yet: the entry that anchors this credential into {named}'s key "
            f"history still needs its members' signatures.\n"
            "Assembling again with more signature files is how you resume; there is no "
            "separate command for it.\n"
        )
        console.out.write(_unnamed(described, alias))
        return
    console.out.write(
        f"{named} issued a credential jointly, and the registry records it from now on.\n"
        + "\n".join(_credential_lines(box, described, console.style,
                                      label="The credential it issued:")) + "\n"
        + f"It is kept under {named}, so `credentials --issued` lists it while you are acting "
          f"as the multisig — here, and at every other member's terminal, because each of you "
          f"keeps your own copy of it under the multisig rather than under yourself.\n"
          "Handing it to the party it is about is `multisig grant`, which is these same four "
          "steps again — a grant carries the group's endorsement on the message, so one "
          "member's is not the group's.\n"
        + _unnamed(described, alias)
    )


def _assembled_revocation(box, session, described, revocation, alias, signatures) -> None:
    """A revocation the group has made, and the reach it does not have."""
    console = session.console
    named = _identifier_named(box, described.gid)
    if not _landed(box, described):
        console.out.write(
            f"Nothing is revoked yet: the entry that anchors this revocation into {named}'s key "
            f"history still needs its members' signatures.\n"
            "Assembling again with more signature files is how you resume; there is no "
            "separate command for it.\n"
        )
        console.out.write(_unnamed(described, alias))
        return
    console.out.write(
        f"{named} revoked that credential in "
        f"{_registry_words(box, described, console.style)}.\n"
        f"The registry says so from now on, so anybody who gathers it — including anyone who "
        f"has already been shown the credential — reads it as revoked when they next look.\n"
        f"The holder has NOT been told. Nobody has conveyed the grown chain to them, so their "
        f"own copy still re-checks as issued until somebody does.\n"
        + _unnamed(described, alias)
    )


def _landed(box, described) -> bool:
    """Whether the key history has reached the point this act anchors at, asked of the store.

    One question for a rotation and for all three TEL acts, because it is the same question: a
    TEL event is accepted only once its anchor is in the issuer's key history, so the anchor
    landing is what "did it happen" means for every one of them.

    Reached, rather than sitting exactly there. A key history that has moved PAST this point has
    still passed through it, and it can do so between the act landing and this screen being
    drawn — most visibly where one member's own signature already meets the threshold, in which
    case proposing completes the act and anything after it is a later event. Never heti's own
    arithmetic about how many artifacts were folded; always the store's own position.
    """
    return box.facet(aid=described.gid).key_state.sn >= described.sn


def _unnamed(described, alias: str) -> str:
    """Say plainly when the name a person typed had nothing to name.

    `multisig assemble <alias>` is one shape over every kind, because a person handed a file is
    not supposed to know which kind it is — so the argument's meaning depends on the kind, and
    for an issuance and a revocation there is nothing for it to mean. Ignoring it silently would
    leave somebody believing they had named something.
    """
    return (f"The name you gave is not used for this kind of act: {_ACT_NOUNS[type(described)]} "
            f"is recorded in the registry it names, so there was nothing here to name.\n")


_ACT_NOUNS: dict[type, str] = {
    produce_grouping.GroupIssuance: "an issuance",
    produce_grouping.GroupRevocation: "a revocation",
}
"""The two kinds whose assembly names nothing, in the words the sentence above needs."""


def _circulate(acting: str) -> str:
    """Where a proposal goes next, as the two commands the other members type."""
    return ("Send that file to every other member. Each of them answers with `multisig join`, "
            f"and any member folds the answers in with `multisig assemble {acting} <file> "
            f"<signature-file>...`.\n")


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
            # have not been introduced to — so it gets a line under the row rather than
            # padding the name column out to 44 characters. Nothing else on the screen
            # carries it, so this is the value's only appearance, not a second one.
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
    lines += _drift_lines(described)
    return "\n".join(lines) + "\n"


def _drift_lines(described) -> list[str]:
    """What has moved off what the artifact pinned, and what this lockbox cannot say.

    Shared by every screen with a roster on it, because drift is the same fact wherever it is
    read: review REPORTS it and join and assemble refuse it (`@9m5urzxh`), so the words have to
    be the same in both places or a person would think they were being told two things.
    """
    moved = [member for member in described.members if member.moved]
    unknown = [member for member in described.members if member.moved is None]
    lines = []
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
    return lines


def _rotation_screen(box, described, acting: str, style: Style) -> str:
    """One rotation, rendered whole — the screen a person hands over control on.

    Everything `_proposal_screen` shows about a roster, plus the three things only a rotation
    has: where in the key history it sits, how the roster CHANGES, and who is positioned to
    leave. The reader's own position leads, because it is the fact they must not have to work
    out of a table — somebody signing away their own place should never do it by accident.

    **Tick `7qgq` binds every word about a leaver.** ``consented`` is read off the signatures
    attached to the copy in hand: it is a fact about these bytes and never about the world, so a
    leaver who has not signed THIS copy is reported as not having signed this copy, never as
    refusing — heti has no way to learn a refusal at all. And the fact does not survive: once
    the rotation is in the key history the accepted event is byte-identical whether they signed
    or not, so no screen anywhere may say a member departed, left, resigned, agreed or
    consented. All any of them can say is that a member was removed.
    """
    members = described.members
    weighted = isinstance(described.threshold, tuple)
    named = _identifier_named(box, described.gid)
    before = _roster_in_force(box, described.gid)
    mine = next((member for member in members if member.is_me), None)
    lines = [
        f"A multisig rotation, proposed by {_party(box, described.proposer, style)}.",
        _standpoint(described, named, mine, before),
        "",
    ]
    lines += _identifier_lines("The identifier this rotation changes:", described.gid, style)
    lines += [
        "",
        f"It is key event {described.sn} in that identifier's key history, and it follows the "
        f"event {described.prior}.",
        "",
        style.label("Its members after this rotation, in the order this event fixes — the "
                    "same members in another order are another event:"),
    ]
    table = []
    for at, member in enumerate(members):
        row = [f"{at + 1}.", _member_name(member), render_pill(member.aid)]
        if weighted:
            row.append(described.threshold[at])
        row += [_member_standing(box, member), _moved_words(member)]
        if before is not None:
            row.append(_change_words(member, described, before))
        table.append(tuple(row))
    for line, member in zip(_rows(table, style), members):
        lines.append("  " + line)
        if not _member_named(member):
            lines.append(f"      {member.aid}")
    if before is None:
        lines.append("This lockbox does not hold this identifier, so I cannot say which of "
                     "these members are new.")
    lines += [
        "",
        f"Signing anything it does takes {_threshold_words(described.threshold, len(members))}.",
        _rotating_words(described),
        "",
    ]
    lines += _leaving_lines(described)
    lines += _witness_lines(box, described, style)
    lines += _drift_lines(described)
    return "\n".join(lines) + "\n"


def _standpoint(described, named: str, mine, before) -> str:
    """Where the reader stands in this rotation, said before anything else on the screen.

    Four answers, and the order matters more than the wording. Being the member positioned to
    leave comes first because it is the costliest thing a rotation can say to somebody; being
    removed comes next, and is distinguishable from never having been a member only where this
    lockbox holds the identifier — holding it is what proves there was a place to lose.
    """
    if mine is not None and mine.aid in described.departing:
        return (f"It hands your own place in {named} over: you are the member it positions to "
                f"leave. Joining is what puts your signature on this copy, and that signature "
                f"is the only record heti keeps of your part in it.")
    if described.is_mine:
        return (f"It changes who holds {named} and what it takes to act as it. Reading this "
                f"commits you to nothing; joining is what signs.")
    if before is not None:
        return (f"It removes you from {named}: you are not among the members it sets, and this "
                f"event does not carry your key at all — so there is nothing here for you to "
                f"sign, and nothing a signature of yours could do about it.")
    return (f"It changes who holds {named} and what it takes to act as it. Reading this commits "
            f"you to nothing.")


def _change_words(member, described, before) -> str:
    """What this rotation does to one member, against the roster in force."""
    if member.aid in described.departing:
        return "leaving"
    return "stays" if member.aid in before else "joining"


def _rotating_words(described) -> str:
    """What taking the identifier forward again will take, of the members who still can.

    Counted against the ROTATION list rather than the signing list, because they differ the
    moment somebody is on their way out: a leaver is in the signing list at weight 0 and holds
    nothing onward, so counting them among who can rotate would overstate what remains.
    """
    keeping = len(described.rotators)
    if isinstance(described.next_threshold, tuple):
        return (f"Rotating its keys again takes weights adding to at least 1 among the "
                f"{keeping} members who keep rotation authority.")
    return (f"Rotating its keys again takes {_counted(described.next_threshold)} of the "
            f"{keeping} members who keep rotation authority.")


def _leaving_lines(described) -> list[str]:
    """Who is positioned to leave, and exactly what this copy of the event says about them.

    The paragraph under the names is the whole of tick `7qgq` in a person's words, and it is
    not decoration: without it, "has not signed this copy" reads as a refusal, and "has signed
    this copy" reads as a fact that will still be true tomorrow. Neither is so.
    """
    if not described.departing:
        return []
    leaving = ", ".join(_named_member(described, aid) for aid in described.departing)
    lines = [
        f"Positioned to leave: {leaving}. This event carries their key at weight 0, which "
        f"exposes the commitment they made on the way in and leaves them no say afterwards.",
    ]
    for aid in described.departing:
        signed = "has signed" if aid in described.consented else "has not signed"
        lines.append(f"{_named_member(described, aid)} {signed} this copy.")
    if set(described.departing) - set(described.consented):
        lines.append(
            "What that does and does not mean: heti can tell you what these bytes carry, and "
            "nothing else. A copy they signed may not have reached you yet, and heti has no "
            "way to learn that anybody refused — so this is never a report that they said no. "
            "If the remaining weights meet the threshold this event can be assembled whether "
            "or not they ever sign, and once it is in the key history nobody can tell the two "
            "apart."
        )
    else:
        lines.append(
            "That is what these bytes carry, and it does not survive assembly: once this "
            "rotation is in the key history the event is the same whether they signed or not."
        )
    return lines + [""]


def _witness_lines(box, described, style: Style) -> list[str]:
    """The witness change as the delta the event actually carries, and never as a set.

    A ``rot`` has no ``b`` field at all — it carries ``br`` and ``ba`` — so a screen showing
    "its witnesses" would be showing either the delta dressed up as a set or a projection only
    a party holding the prior state could compute.
    """
    if not described.witness_cuts and not described.witness_adds:
        return ["No witnesses are added or dropped, so the machines that receipt its events "
                "stay as they were."]
    lines = [f"It drops the witness {_party(box, aid, style)}."
             for aid in described.witness_cuts]
    lines += [f"It adds the witness {_party(box, aid, style)}."
              for aid in described.witness_adds]
    lines.append(f"After it, {described.witness_threshold} of them must receipt every key "
                 f"event.")
    return lines


def _named_member(described, aid: str) -> str:
    """One member of this artifact, by the name the table gave it."""
    return next((_member_name(member) for member in described.members if member.aid == aid), aid)


def _roster_in_force(box, gid: str):
    """The roster this identifier is running on now, or ``None`` where this lockbox has none.

    ``None`` is the honest answer rather than an empty roster: a party that does not hold the
    identifier cannot say which of a proposed roster's members are new, and an empty tuple would
    make every one of them look new.
    """
    held = next((facet for facet in box.facets() if facet.aid == gid), None)
    if not isinstance(held, produce.GroupFacet):
        return None
    return held.members


def _identifier_named(box, aid: str) -> str:
    """What to call an identifier in a sentence: its alias here, or a phrase that names none."""
    held = next((facet for facet in box.facets() if facet.aid == aid), None)
    return "that identifier" if held is None else _name(held)


_ENVELOPE = ("d", "u", "i", "dt")
"""The attribute-block fields a credential fills in for itself rather than states about anybody.

The same four `heti.anchored.produce.credentials._entry` filters out when it reads a retained
credential, repeated here because that name is private and this screen reads an artifact the
library has not retained yet. If one list ever grows, so must the other.
"""


def _tel_lines(box, described, style: Style, *, verb: str) -> list[str]:
    """What every TEL act's screen ends with: the key event a member is actually signing.

    Worth saying on all three, because it is the thing a reader will otherwise look for and not
    find. A v2 registry event is never signed — it is authenticated by an anchor in the issuer's
    key history — so what a member signs is an ordinary key event of the group's that seals it
    (`@69r2r86e`). Checking what the screen shows above is therefore checking the whole act.
    """
    named = _identifier_named(box, described.gid)
    return [
        f"What you would actually sign is key event {described.sn} in {named}'s key history: "
        f"an entry that seals {verb}. A registry event is never signed itself — the seal is "
        f"what binds it — so what this screen shows is the whole of what you would be "
        f"committing to.",
    ]


def _registry_screen(box, described, acting: str, style: Style) -> str:
    """One proposed registry, and the two values its identifier is computed from.

    Both of them, always. The nonce alone is what a reader will assume makes two members agree,
    and it does not: the moment the event was made is inside its identifier by the ACDC spec's
    own field order, so members converge by signing one proposal and never by agreeing a value
    (`@69r2r86e`, measured 2026-08-18).
    """
    named = _identifier_named(box, described.gid)
    lines = [
        f"A multisig registry, proposed by {_party(box, described.proposer, style)}.",
        f"Opening it gives {named} somewhere to record what it issues, and somewhere a "
        f"revocation would later be recorded. Reading this commits you to nothing; joining is "
        f"what signs.",
        "",
    ]
    lines += _identifier_lines("The registry this would open:", described.regid, style)
    lines += [
        "",
        f"The nonce it pins: {safe(described.nonce)}",
        f"The moment it pins: {safe(described.stamp)}",
        "Both of those are what its identifier is computed from, so members do not agree on a "
        "registry by agreeing on a nonce — they agree by signing this one proposal.",
        "",
    ]
    lines += _tel_lines(box, described, style, verb="this registry into it")
    return "\n".join(lines) + "\n"


def _issuance_screen(box, described, acting: str, style: Style) -> str:
    """One proposed credential, whole — what the group's name would go on.

    Everything a member needs in order to judge the claim, and the loudest possible line where
    they cannot: a schema this lockbox does not hold is a schema whose requirements nobody here
    can check, so what the credential says might be missing half of what it should say.

    Every value on this screen was written by whoever proposed it, so every one of them is read
    through ``safe`` — attribute values most of all, because an attribute is the one place in
    heti where a counterparty writes prose that another person reads in order to decide.
    """
    named = _identifier_named(box, described.gid)
    lines = [
        f"A multisig issuance, proposed by {_party(box, described.proposer, style)}.",
        f"Signing it puts {named}'s name to the credential below — jointly, so it is your word "
        f"as much as theirs. Reading this commits you to nothing; joining is what signs.",
        "",
    ]
    lines += _credential_lines(box, described, style,
                               label="The credential this would issue:")
    lines.append("")
    lines += _tel_lines(box, described, style,
                        verb="this credential and the registry entry recording it")
    return "\n".join(lines) + "\n"


def _credential_lines(box, described, style: Style, *, label: str) -> list[str]:
    """One credential as lines: what it is, who it is between, and every word it states.

    Shared by the screen that proposes an issuance and the one that reports it, because it is
    the same credential and a person should be able to read it the same way twice. What is NOT
    shared is the framing around it — "the credential this would issue" is a lie the moment it
    has been issued, which is the kind of thing only reading the real screen catches.
    """
    lines = list(_identifier_lines(label, described.said_acdc, style))
    lines += ["", _schema_words(box, described.schema)]
    lines.append(f"Issued by {_party(box, described.gid, style)}, in its registry "
                 f"{_registry_words(box, described, style)}.")
    # Every read of the attribute block happens INSIDE a filter, rather than through a local
    # bound once above: that is what `tests/tui/test_untrusted.py` can actually check, and the
    # stricter rule is the point — "it was filtered three lines ago" is something a test would
    # have to take on faith.
    issuee = safe(described.attributes.get("i") or "")
    if issuee:
        lines.append(f"Issued to {_party(box, issuee, style)}.")
    else:
        lines.append("It names no holder, so it binds to nobody in particular.")
    dated = safe(described.attributes.get("dt") or "")
    if dated:
        lines.append(f"Issued at {dated}, by its own account.")
    stated = safe_all(f"{field}: {value if isinstance(value, str) else json.dumps(value)}"
                      for field, value in described.attributes.items()
                      if field not in _ENVELOPE)
    if stated:
        lines.append(style.label("What it says:"))
        lines.extend(f"  {said}" for said in stated)
    else:
        lines.append("It states no attributes of its own.")
    return lines


def _revocation_screen(box, described, acting: str, style: Style) -> str:
    """One proposed revocation: which credential, and what revoking does not say.

    It re-states nothing about the credential's content, which is the honest shape — the chain's
    head names its SAID and whoever holds it already has the bytes — so the screen says what the
    act reaches and, more importantly, what it does not.
    """
    named = _identifier_named(box, described.gid)
    lines = [
        f"A multisig revocation, proposed by {_party(box, described.proposer, style)}.",
        f"Signing it is {named} saying in public that it no longer stands behind the credential "
        f"below. It says nothing about why, and nothing about what the credential claimed. "
        f"Reading this commits you to nothing; joining is what signs.",
        "",
    ]
    lines += _identifier_lines("The credential this would revoke:", described.said_acdc, style)
    lines += [
        "",
        f"It is recorded in the registry {_registry_words(box, described, style)}.",
        "The holder is not told by this. Anybody who gathers the registry reads it as revoked "
        "from then on, and their own copy re-checks as issued until somebody conveys the grown "
        "chain to them — heti moves nothing between parties.",
        "",
    ]
    lines += _tel_lines(box, described, style, verb="this revocation into it")
    return "\n".join(lines) + "\n"


def _schema_words(box, said: str) -> str:
    """Which schema a proposed credential is under, and whether this lockbox can read it."""
    entry = next((held for held in box.schemas() if held.said == said and held.known), None)
    if entry is None:
        return (f"Under a schema this lockbox does not hold, {safe(said)} — so I cannot show "
                f"you what it requires, and neither of us can tell whether what it says below "
                f"is all of what it should say. Run `learn <file-or-url>` before you sign.")
    return f"Under {_schema_name(entry)} — the schema this lockbox holds as {safe(said)}."


def _registry_words(box, described, style: Style) -> str:
    """A registry by the name its owner gave it here, or by its identifier in full."""
    # A multisig's registries are reached through a membership of it, since the group itself
    # is a contact rather than one of mine (@6z382ntl).
    owners = [facet for facet in box.facets()
              if isinstance(facet, produce.OwnFacet) and facet.aid == described.gid]
    owners += [membership for facet in box.facets() if isinstance(facet, produce.OwnFacet)
               for membership in facet.memberships() if membership.group.aid == described.gid]
    held = next((registry for owner in owners for registry in owner.registries()
                 if registry.regid == described.regid), None)
    if held is None:
        return f"{safe(described.regid)}"
    return f"{_registry_name(held)}  {paint(render_pill(held.regid), style)}"


def _identifier_lines(label: str, aid: str, style: Style) -> list[str]:
    """A party's identifier as `whois` shows one: a label, then entviz's whois line.

    One line and not two (@52lcyt3r). The whois line already carries the value whole, and a
    space separates it from the glyph prefix — so the gestures anybody actually copies with,
    a double-click or a drag across the text, take the value and leave the prefix.
    """
    return [style.label(label), paint(render_whois(aid), style)]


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

    acting = None if session.active is None else _capacity(session.active)
    recovery = session.recovery
    session.lockbox, session.active = None, None
    box.close()
    try:
        report = produce.Lockbox.back_up(path=home, passcode=passcode, archive=words[0],
                                         secret=chosen, force=flags["force"])
    finally:
        _reopen(session, home, passcode, acting, recovery)

    console.out.write(
        f"Backed up to {safe(report.archive)}.\n"
        f"{report.size:,} bytes, {report.files} files, encrypted with AES-256.\n"
        + ("Only the secret you typed opens it, and this lockbox's passcode will not.\n"
           if chosen is not None else
           "Only this lockbox's passcode opens it, so keep the two of them apart.\n")
        + "I closed the lockbox while I copied it, so nothing could be caught half written; "
          "it is open again.\n"
          "The archive does not contain the recovery code. Keep the archive and code apart.\n"
    )
    return 0


def _reopen(session: Session, home: str, passcode: str,
            acting: tuple[str, str | None] | None, recovery: str | None = None) -> None:
    """Put the lockbox back, and the capacity with it, if that passcode still opens it.

    The one way this fails is a passcode that does not open the lockbox, which is also why the
    backup failed — so the refusal a person reads is that one, and its own remedy is `open
    <path>`. Swallowing it here is what keeps the screen from reporting the same mistake twice.
    """
    try:
        session.lockbox = produce.Lockbox.open(path=home, passcode=passcode,
                                               recovery=recovery)
    except BakoboError:
        session.recovery = None
        return
    session.recovery = recovery
    if acting is None:
        session.active = None
        return
    member, gid = acting
    facet = session.lockbox.facet(aid=member)
    session.active = facet if gid is None else next(
        membership for membership in facet.memberships() if membership.group.aid == gid)


def _capacity(active) -> tuple[str, str | None]:
    """The acting capacity as plain identifiers, so it survives a close and reopen."""
    if isinstance(active, produce.Membership):
        return active.member.aid, active.group.aid
    return active.aid, None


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
        "The restored lockbox needs its recovery code to mint, rotate, or abandon.\n"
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

_MULTISIG_REGISTRY: dict[str, Callable[[list[str], Session], int]] = {
    "create": _multisig_registry_create,
}
"""The registry acts of the ceremony, by the word after ``multisig registry`` — `_REGISTRY`'s
shape one verb along, so the two surfaces read the same way."""

_MULTISIG: dict[str, Callable[[list[str], Session], int]] = {
    "propose": _multisig_propose,
    "review": _multisig_review,
    "join": _multisig_join,
    "assemble": _multisig_assemble,
    "rotate": _multisig_rotate,
    "registry": _multisig_registry,
    "issue": _multisig_issue,
    "revoke": _multisig_revoke,
    "grant": _multisig_grant,
}
"""The ceremony's acts, by the word a person types after ``multisig``.

Four verbs and four things they can be about. `review`, `join` and `assemble` serve every kind,
because the library's do — a person handed a file should not have to know in advance whether it
is an inception, a rotation, a registry, an issuance or a revocation — so only the proposing
half grows a command per kind.

No lead among them and no resume beside them: every member runs the same four, and assembling
again with whatever signatures are in hand is what resuming is (@7eqlgph8).
"""

_SCREENS: dict[type, Callable] = {
    produce.GroupProposal: _proposal_screen,
    produce.GroupRotation: _rotation_screen,
    produce_grouping.GroupRegistry: _registry_screen,
    produce_grouping.GroupIssuance: _issuance_screen,
    produce_grouping.GroupRevocation: _revocation_screen,
    produce_grouping.GroupGrant: _grant_screen,
}
"""Which screen renders which artifact, by the read model the library hands back.

Keyed by type rather than by a route string, because the type IS the library's answer to "what
kind of act is this" — `review` dispatches on the route once, and a second dispatch here on a
string it parsed itself would be a second place for the two to disagree.
"""

_TEL_NOT_YOURS = ("This lockbox does not hold the identifier that act would be under, so there "
                  "is nothing here for you to sign.\n")
"""What the three TEL kinds say to a reader who holds no part of the group. One string, because
the three acts differ in what they do and not at all in what being outside them means."""

_NOT_YOURS: dict[type, str] = {
    produce.GroupProposal:
        "You are not among its members, so there is nothing here for you to sign. Whoever sent "
        "it either meant somebody else or built the wrong list of members.\n",
    produce.GroupRotation:
        "You are not among its members, so there is nothing here for you to sign. Whoever sent "
        "it either meant somebody else or built the wrong list of members.\n",
    produce_grouping.GroupRegistry: _TEL_NOT_YOURS,
    produce_grouping.GroupIssuance: _TEL_NOT_YOURS,
    produce_grouping.GroupRevocation: _TEL_NOT_YOURS,
    produce_grouping.GroupGrant: _TEL_NOT_YOURS,
}
"""What a reader the artifact does not name is told, per kind.

A rotation says exactly what an inception says, deliberately: from a lockbox that holds no
roster, "you were removed" and "you were never in it" are the same fact, and the screen's own
second line says the stronger thing only where the identifier is held here and the difference
is therefore knowable.
"""

_JOINING: dict[type, str] = {
    produce.GroupProposal:
        "Joining signs this configuration as {acting} and commits you to the identifier above. "
        "Run `multisig join {path} <out-file>` when its members and thresholds are what you "
        "expect.\n",
    produce.GroupRotation:
        "Joining signs this rotation as {acting} and commits you to the members and thresholds "
        "above. Run `multisig join {path} <out-file>` when they are what you expect.\n",
    produce_grouping.GroupRegistry:
        "Joining signs this registry as {acting}. Run `multisig join {path} <out-file>` when "
        "the identifier above is the one you meant to open.\n",
    produce_grouping.GroupIssuance:
        "Joining signs this issuance as {acting}. Run `multisig join {path} <out-file>` when "
        "what it says is what you expect.\n",
    produce_grouping.GroupRevocation:
        "Joining signs this revocation as {acting}. Run `multisig join {path} <out-file>` when "
        "the credential above is the one you mean to take back.\n",
    produce_grouping.GroupGrant:
        "Joining signs this grant as {acting}. Run `multisig join {path} <out-file>` when the "
        "party above is the one you mean to let hold it.\n",
}
"""The one command that signs, per kind — named only where it would be accepted."""

_SIGNED: dict[type, tuple[str, str, str]] = {
    produce.GroupProposal: (
        "The identifier you signed for:",
        "You signed this configuration as {acting}, which commits you to the identifier it "
        "derives.",
        "It appears among your contacts from now on, as a multisig you take part in; `rename` "
        "gives it a name of your own here.\n",
    ),
    produce.GroupRotation: (
        "The identifier whose keys you signed for:",
        "You signed this rotation as {acting}, which commits you to the members and thresholds "
        "it sets.",
        "",
    ),
    produce_grouping.GroupRegistry: (
        "The registry you signed for:",
        "You signed this registry as {acting}, which commits the identifier it is under to "
        "opening it.",
        "",
    ),
    produce_grouping.GroupIssuance: (
        "The credential you signed for:",
        "You signed this issuance as {acting}, which puts the group's name to the credential it "
        "carries.",
        "",
    ),
    produce_grouping.GroupRevocation: (
        "The credential you signed to take back:",
        "You signed this revocation as {acting}, which is the group saying in public that it no "
        "longer stands behind that credential.",
        "",
    ),
    produce_grouping.GroupGrant: (
        "The credential you signed to hand over:",
        "You signed this grant as {acting}, which puts the group's name to letting another "
        "party hold that credential.",
        "",
    ),
}
"""What a signature went on, per kind: the label over the identifier, the sentence, and the one
line that only an inception has — a group that did not exist before now appears among contacts.
"""

_SUBJECTS: dict[type, str] = {
    produce.GroupProposal: "gid",
    produce.GroupRotation: "gid",
    produce_grouping.GroupRegistry: "regid",
    produce_grouping.GroupIssuance: "said_acdc",
    produce_grouping.GroupRevocation: "said_acdc",
    produce_grouping.GroupGrant: "said_acdc",
}
"""Which value each kind of act is ABOUT — the one a person would copy off the screen."""


def _subject(described) -> str:
    """The identifier or SAID this act is about, whichever the kind's own subject is."""
    return getattr(described, _SUBJECTS[type(described)])


_ASSEMBLED: dict[type, Callable] = {
    produce.GroupProposal: _assembled_inception,
    produce.GroupRotation: _assembled_rotation,
    produce_grouping.GroupRegistry: _assembled_registry,
    produce_grouping.GroupIssuance: _assembled_issuance,
    produce_grouping.GroupRevocation: _assembled_revocation,
    produce_grouping.GroupGrant: _assembled_grant,
}
"""What folding signatures in produced, per kind. Each reporter answers the same two questions —
did it land, and what is owed if not — over the value the library handed back for that kind."""


COMMANDS: dict[str, Callable[[list[str], Session], int]] = {
    "help": help_command,
    "quit": quit_command,
    "exit": quit_command,
    "open": open_command,
    "create": create_command,
    "recovery": recovery_command,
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
    "remember": remember_command,
    "confirm": confirm_command,
    "flags": flags_command,
    "refresh": refresh_command,
    "temp-witness": temp_witness_command,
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


READ_CAP = boxing.FETCH_CAP
"""The most heti will read from one file (`this.i` @43yrwwmz).

The same number the fetch door uses, and deliberately not a second one. A ceremony artifact is
smaller than a key history in practice, so a tighter bound here would buy nothing and would be a
distinction somebody later has to explain."""


def _read_bytes(path: str, *, cap: int | None = None) -> bytes:
    """One ceremony's bytes, as they were handed over. Whatever they are, the library judges.

    Read in chunks and stopped at :data:`READ_CAP`, for the reason the fetch door has: a grant or
    a proposal is written by a counterparty, and everything heti checks about what those bytes
    mean runs after they are in memory (@43yrwwmz). A person who mistyped a path onto something
    enormous gets the same refusal, which is the same service.
    """
    ceiling = READ_CAP if cap is None else cap
    try:
        with open(path, "rb") as source:
            held = source.read(ceiling + 1)
    except OSError as failure:
        raise produce_errors.FILESYSTEM_REFUSED(
            path=path, cause=failure.strerror or str(failure),
        ) from failure
    if len(held) > ceiling:
        raise produce_errors.OVERSIZE(where=path, cap=str(ceiling))
    return held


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
    if isinstance(facet, produce.GroupFacet):
        return f"{_multisig(facet)}, {_taking_part(facet)}"
    return "other, confirmed" if facet.confirmed else "other, unconfirmed"


def _taking_part(group) -> str:
    """Whether one of this lockbox's identifiers takes part in ``group`` or took part. A group
    facet exists only where some member's hab does, so "neither" never arises here.

    Read off the memberships, never off holding the group's hab: a member that has been removed
    still holds it (tick 6sad)."""
    box = group._lockbox
    mine = [membership for facet in box.facets() if isinstance(facet, produce.OwnFacet)
            for membership in facet.memberships() if membership.group.aid == group.aid]
    if any(membership.current for membership in mine) or not group.complete:
        return "you take part"
    # Never "you are not a member": a lockbox that never took part cannot tell a multisig from
    # any other identifier with several keys, since the key history does not say (Copilot on
    # bakobo/heti#34), so it lists such an identifier as an ordinary contact instead.
    return "you took part"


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


def _established(facet):
    """One entry's key state, or the refusal that this lockbox has never learned any.

    An address-book entry can exist with nothing behind it since @93zcwvcs — an identifier
    that carries its own key is worth writing down before anybody has fetched anything —
    so a screen that reads key state has to answer for the case where there is none. The
    store holding no event for it is the same fact `resolve` and `refresh` already report:
    nothing reached this far, and better evidence is the remedy.

    Somebody else's entry only. One's own identifier with no event on record has a better
    reason than this one and the library states it — a multisig identifier short of its
    members' signatures says exactly that — and answering "fetch more evidence" over the
    top of it would send the person somewhere they can do nothing.
    """
    # A multisig is a contact now (@6z382ntl), but one short of its members' signatures has the
    # library's better reason, so it is not "somebody else's entry" in this sense.
    if (isinstance(facet, produce.OtherFacet) and not isinstance(facet, produce.GroupFacet)
            and not facet.events()):
        raise produce_errors.MISSING_KEL(aid=facet.aid)
    return facet.key_state


def _mine(box, query: str, *, acting=None):
    """One of this lockbox's own identifiers, which is what an act can be performed as — or,
    for a multisig, the membership through which one of them acts for it."""
    facet = _locate(box, query)
    if isinstance(facet, produce.GroupFacet):
        return _contributing(box, facet, query, acting=acting)
    if not isinstance(facet, produce.OwnFacet):
        raise errors.FACET_NOT_MINE(alias=query)
    return facet


def _finish(coroutine):
    """The library's network verbs are async; the REPL is a synchronous flow. Each such
    command runs its one coroutine to completion on a fresh loop — the calling thread
    holds none, and holding one open between commands would be state the session model
    does not grant this layer (docs/tui-design.md §3)."""
    return asyncio.run(coroutine)


# --- composing an alias out of what a person answered (`this.i` @8t5uez4y) ---------------
#
# heti holds who, in what role, in what scope, and renders the alias from them. These are the
# pieces every naming command shares: which flags say "compose", what to ask when the line did
# not say, and the one call that composes and stores together.
#
# Nothing here refuses a person a name of their own. `--alias` still means the exact string
# that follows it, an identifier can still be minted with no name at all, and a prompt nobody
# is there to answer leaves things exactly as they were before any of this existed.


_ROLE_ASKED = ("What is this identifier for? A role — treasurer, buyer, personal — or blank "
               "to leave it unnamed: ")
_SCOPE_ASKED = ("In what context? An organization or a relationship, or blank if it is not "
                "worth naming: ")


def _naming_given(flags) -> bool:
    """Whether a line asked for an alias to be composed rather than taken as typed."""
    return any(flags.get(name) is not None for name in ("who", "role", "scope")) or flags["mine"]


def _demand_one_naming(flags, verb: str) -> None:
    """A line names an identifier one way or the other, and never both.

    `--alias` is the string as typed and the parts are what heti composes from; a line carrying
    both has not decided which it meant, and guessing between them would silently discard
    whichever the person cared about.
    """
    if flags.get("alias") is not None and (flags.get("role") is not None
                                           or flags.get("scope") is not None):
        raise errors.COMMAND_MALFORMED(
            cause=f"`--alias` takes the label as typed and `--role` composes one, so {verb} "
                  f"cannot do both"
        )
    if flags.get("role") is None and flags.get("scope") is not None:
        raise errors.COMMAND_MALFORMED(
            cause="`--scope` says what context a role sits in, and no `--role` was named"
        )


def _parts_for_mint(flags, console) -> dict | None:
    """What to name a new identifier of one's own, from the line or from the person.

    ``None`` where there is nothing to compose: a label was given as typed, or nobody named a
    role. Answers are gathered here and composed *after* the identifier exists, because minting
    is permanent and naming is not — a name that will not compose should cost a refusal and
    never the identifier.

    Reflexive throughout, because ``mint`` makes an identifier of one's own and the subject of
    its alias is therefore the person at the keyboard. COIA writes the pronoun for whichever
    language the lockbox is set to, so there is no name to ask for and one question fewer.
    """
    if flags.get("alias") is not None:
        return None
    if flags.get("role") is not None:
        return dict(role=flags["role"], scope=flags.get("scope") or "", reflexive=True)
    role = _asked(console, _ROLE_ASKED)
    if not role.strip():
        # A blank line, or no line at all: a piped script, or a terminal at Ctrl-D. Either way
        # nobody said what this is for, and an identifier with no name is what `mint` has always
        # produced when nothing named it.
        return None
    return dict(role=role, scope=_asked(console, _SCOPE_ASKED), reflexive=True)


def _asked(console, question: str) -> str:
    """One answer, with running out of input read as a blank line.

    A prompt only reaches a person when there is a person there. Piped input ends, a terminal
    takes Ctrl-D, and neither is a failure — both mean this question went unanswered, which the
    callers here already have an answer for.
    """
    try:
        return console.ask(question)
    except EOFError:
        return ""


_WHO_ASKED = ("Who is this? A name you would recognize, or blank to leave the entry "
              "unnamed: ")

TRUSTED = "trusted"
"""The word that records a value as having arrived over a channel already known to be theirs.

A word rather than a keystroke, and the same shape `confirm`, `abandon` and `forget` already use.
y/n is what people answer without reading, and an answer that clears doubt more cheaply than the
ceremony it stands in for is how a ceremony gets hollowed out (@7zqsgz78)."""


def _parts_for_contact(flags, console) -> dict | None:
    """What to call somebody else's identifier, from the line or from the person.

    Three questions rather than `mint`'s two, because the subject of this alias is not the person
    answering. ``None`` where there is nothing to compose — a label was given as typed, or nobody
    named anybody — and a blank subject ends it there, since a role with no subject describes
    nothing.

    `--mine` is refused rather than ignored. It says the subject is the person at the keyboard,
    and both of these doors are for an identifier somebody else holds; a line that said it has
    misunderstood which command it is on.
    """
    if flags["mine"]:
        raise errors.COMMAND_MALFORMED(
            cause="`--mine` names your own identifier, and this is somebody else's"
        )
    if flags.get("alias") is not None:
        return None
    if flags.get("role") is not None or flags.get("who") is not None:
        if not flags.get("who"):
            raise errors.COMMAND_MALFORMED(
                cause="`--role` says what somebody is for, and no `--who` named them"
            )
        return dict(who=flags["who"], role=flags.get("role") or "",
                    scope=flags.get("scope") or "", reflexive=False)
    who = _asked(console, _WHO_ASKED)
    if not who.strip():
        return None
    return dict(who=who, role=_asked(console, _ROLE_ASKED),
                scope=_asked(console, _SCOPE_ASKED), reflexive=False)


def _ask_provenance(facet, session: Session, *, trusted: bool) -> None:
    """Where the value came from, asked at the moment the entry is made (@7zqsgz78).

    The convention's unverified flag records that doubt about the alias assertion is unresolved,
    and its own registry says a generator must set it only where it *cannot* establish that
    assertion at creation. Somebody who received an identifier over a channel they already knew
    was the other party's has established it, out of band, before heti ever saw the value — so
    heti asks rather than assuming, which is the clause of @7qcm7m6u this corrects.

    The question is about the whole assertion and not the link. Confirming who somebody is while
    leaving their capacity open does not clear the flag, so the prompt names what is being
    vouched for in the words the person themselves just typed.

    Silence is the careful reading, every time: a blank line, a piped script that ended, a
    terminal at Ctrl-D. Nobody is talked into a confirmation by a prompt they skipped.
    """
    console = session.console
    if not trusted:
        console.out.write(
            f"Saying this came over a trusted channel means you are satisfied that "
            f"{_vouched(facet)} — not only that it reached you unaltered.\n"
        )
        trusted = _asked(console, f"Type {TRUSTED} if it came to you over a channel you "
                                  f"already knew was theirs: ") == TRUSTED
    if trusted:
        facet.confirm(ground="it arrived over a channel already known to be theirs")
        console.out.write(
            f"Recorded as trusted, so {_name(facet)} carries no doubt.\n"
        )
    else:
        console.out.write(
            f"Left unconfirmed, which is what {_name(facet)} says wherever it travels. "
            f"`confirm` records it later, once you have compared the whole value over a "
            f"channel you trust.\n"
        )
    _reflag(facet, session)


def _vouched(facet) -> str:
    """What an entry's alias asserts, said back in the person's own words.

    Its parts where it has them, because that is the assertion the flag qualifies — the subject,
    the capacity and the context, all three of which the convention holds a confirmation to. A
    label heti did not compose has no parts to read out, so the identifier stands for itself.
    """
    named = facet.naming
    if not named.parted:
        return f"this really is the identifier you mean by {_name(facet)}"
    where = f" at {safe(named.scope)}" if named.scope else ""
    return (f"this identifier is {safe(named.who)}, acting as {safe(named.role)}{where}")


def _reflag(facet, session: Session) -> None:
    """Write the flags heti now believes apply, through the one mutator that takes them.

    A no-op for an entry heti did not compose: a label is the person's own, and heti only ever
    reads the flags off one (@8t5uez4y). For a composed alias this is where the digit appears or
    goes away, which is what makes the warning travel with the name.
    """
    named = facet.naming
    if not named.parted:
        return
    flags = _flags_for(facet, session)
    if flags == named.flags:
        return
    facet.rename(
        alias=aliasing.rendered(named, language=_language_of(session), flags=flags),
        who=named.who, role=named.role, scope=named.scope, reflexive=named.reflexive,
        flags=flags,
    )


def _settings_of(session: Session):
    """This lockbox's own copy of the settings, read fresh (@7trt3us8)."""
    box = _open_lockbox(session)
    return configuring.read(configuring.lockbox_file(box.path))


def _unaccepted(facet, session: Session) -> tuple[str, ...]:
    """What is weak about this identifier that nobody has agreed to live with (@4dyjv053).

    The re-set policy §6.4 requires, in one expression: the facts are re-derived every time, and
    what the acceptance record removes is the ones somebody already decided about. A weakness
    that turns up later was not covered by that decision and sets the flag again.

    An entry whose key state heti has never learned is judged as nothing at all. A contact
    written down rather than resolved has no witnesses to count, and a flag written on an
    absence would be a warning about heti's own ignorance wearing the identifier's name.
    """
    try:
        state = facet.key_state
    except KeyError:
        # keripy answers a prefix it holds no key events for by raising out of its own store,
        # which is how an identifier written down rather than resolved arrives here (@93zcwvcs).
        # A flag written on an absence would be a warning about heti's own ignorance wearing
        # the identifier's name.
        return ()
    found = judging.weaknesses_of(state, _settings_of(session))
    accepted = judging.accepted_in(facet.accepted_weaknesses)
    return tuple(weak for weak in found if weak not in accepted)


def _flags_for(facet, session: Session, *, adding: str = "") -> str:
    """Which registry digits heti believes belong on this entry now.

    The ones the store already holds, whatever ``adding`` has just been observed, and the
    unverified flag wherever a contact has not been confirmed. Absence is never a guarantee, so
    this asserts nothing by leaving a digit off — it records only what heti knows it has been
    told (@9nk9w47r).

    Only the unverified flag is derived here, because it is the only one with a stored decision
    behind it that can change in both directions. Test, retired and compromised are written at
    the moment heti observes them and are never taken off again: two of the three are terminal in
    the convention, and the third is a fact about how an identifier was made.
    """
    carried = set(facet.naming.flags) | set(adding)
    if isinstance(facet, produce.OtherFacet) and not facet.confirmed:
        carried.add(coia.FLAG_UNVERIFIED)
    else:
        carried.discard(coia.FLAG_UNVERIFIED)
    # Derived rather than stored, because the underlying facts can change in both directions —
    # a rotation adds witnesses, and a stricter policy takes the slack away. What is stored is
    # the acceptance, which is the decision (@4dyjv053).
    if _unaccepted(facet, session):
        carried.add(coia.FLAG_UNFIT)
    else:
        carried.discard(coia.FLAG_UNFIT)
    return coia.canonical_flags("".join(carried))


def _laboratory(inherited, subject: str) -> str:
    """What the screen says when a witness has declared itself laboratory infrastructure.

    Every automatic flag is announced where it happens (@9nk9w47r), and this one has to name the
    witness as well as the digit: the fact belongs to the witness rather than to the identifier,
    and the person's remedy — designate somebody else — is about the witness.
    """
    plural = len(inherited.declared) > 1
    listed = "".join(f"{aid}\n" for aid in inherited.declared)
    return (
        f"{subject} designates "
        f"{'witnesses that say they belong' if plural else 'a witness that says it belongs'} "
        "to a test environment, and an identifier inherits that from any witness that says it:\n"
        f"{listed}"
        "So its name carries COIA's test flag from here on. Nothing clears that — a test "
        "identifier does not become a production one — and it stays on the name even if "
        f"{'those witnesses later say' if plural else 'that witness later says'} otherwise.\n"
    )


def _unasked(inherited, subject: str) -> str:
    """What the screen says when heti reached some of a witness set and not the rest.

    Only ever printed when nothing was declared, because the union is monotone: once a tag is
    found, a witness heti could not reach cannot change the answer. When nothing was found, the
    difference between "they said nothing" and "heti never asked" is the whole difference between
    a weak signal and none at all, and silence must never read as assurance (@0uq4v4fg).
    """
    plural = len(inherited.unasked) > 1
    listed = "".join(f"{aid}\n" for aid in inherited.unasked)
    return (
        f"I hold no address for {'these witnesses' if plural else 'this witness'} {subject} "
        f"designates, so I have not been able to ask "
        f"{'whether they are' if plural else 'whether it is'} laboratory infrastructure:\n"
        f"{listed}"
        "That is not the same as being told no. Resolving their OOBIs would let me ask.\n"
    )


def _inherited(facet, session: Session, subject: str) -> str:
    """Write the flag a facet's witness set calls for, and hand back what the screen owes.

    Two steps in one call because they must not come apart: the flag goes on before the screen
    that prints the name, and the sentence explaining it goes after. Returning the text rather
    than writing it lets the caller put it in the right place without being able to skip the
    write.
    """
    inherited = facet.inherited
    if produce.TESTNET in inherited.tags:
        _observed(facet, session, coia.FLAG_TEST)
        return _laboratory(inherited, subject)
    return _unasked(inherited, subject) if inherited.unasked else ""


def _observed(facet, session: Session, digit: str) -> None:
    """Write a flag heti has just seen the grounds for onto the alias, if there is one to write.

    A no-op for an entry heti did not compose, which is the standing rule: a label is the
    person's own string and heti only ever reads the flags off one (@8t5uez4y). A no-op too when
    the digit is already there, so an act repeated is not a write repeated.
    """
    named = facet.naming
    if not named.parted or digit in named.flags:
        return
    flags = _flags_for(facet, session, adding=digit)
    facet.rename(
        alias=aliasing.rendered(named, language=_language_of(session), flags=flags),
        who=named.who, role=named.role, scope=named.scope, reflexive=named.reflexive,
        flags=flags,
    )


def _parts_for_rename(flags, named) -> dict:
    """The parts an entry will have after this line, over the ones it has now.

    An entry that already has parts keeps the ones the line does not mention, which is what
    makes a promotion one word. A partless one has nothing to keep, so the line has to say who
    the subject is — heti will not read the old label to guess, which is the inference COIA
    rules out and the reason the parts are stored in the first place.
    """
    subject_given = flags.get("who") is not None or flags["mine"]
    if flags.get("who") is not None and flags["mine"]:
        raise errors.COMMAND_MALFORMED(
            cause="`--who` names somebody else and `--mine` says it is yours"
        )
    if not named.parted and not subject_given:
        raise errors.COMMAND_MALFORMED(
            cause="that entry has no parts yet, so say whose it is: `--mine` or `--who <name>`"
        )
    reflexive = named.reflexive if not subject_given else flags["mine"]
    role = flags.get("role") if flags.get("role") is not None else named.role
    scope = flags.get("scope") if flags.get("scope") is not None else named.scope
    return dict(role=role, scope=scope, reflexive=reflexive,
                who="" if reflexive else (flags.get("who") or named.who))


def _name_from_parts(facet, session: Session, *, role: str, scope: str, reflexive: bool,
                     who: str = "") -> None:
    """Compose an alias from the parts and store both, in the one call that takes them together.

    The flags heti believes apply ride along, because this is a rename and not a change of what
    anybody has decided about the identifier. A rename that silently dropped a warning would be
    the escape hatch nobody meant to reach for — and a newly resolved contact carries the
    unverified flag from the moment it has a name to carry it on, so the screen that prints the
    name straight afterwards is telling the truth rather than a version of it that the next line
    corrects.
    """
    flags = _flags_for(facet, session)
    alias = aliasing.compose(
        language=_language_of(session), who=who, role=role, scope=scope,
        reflexive=reflexive, flags=flags,
    )
    facet.rename(alias=alias, who=who, role=role, scope=scope, reflexive=reflexive,
                 flags=flags)


def _language_of(session: Session) -> str:
    """Which language this lockbox composes aliases in (@8t5uez4y).

    Read from the lockbox's own copy of the settings every time rather than held on the session:
    the copy is the only thing consulted after creation (@7trt3us8), and a value cached at open
    would keep answering after somebody edited it.
    """
    box = _open_lockbox(session)
    return configuring.language_of(configuring.read(configuring.lockbox_file(box.path)))


def _name(facet) -> str:
    """Alias first; an un-aliased facet is named by its identifier in full, because
    inventing a name would be a worse lie than showing the bytes (docs/tui-design.md §4).
    Acting for a multisig is named by the multisig, whose act it is."""
    if isinstance(facet, produce.Membership):
        facet = facet.group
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

    The SAID gets the one line an identifier gets on the `whois` screen and for the same
    reason (@52lcyt3r): entviz's whois line, which ties this screen to the row it came from
    by eye and carries the value whole, so nothing is gained by printing it again.

    What a schema declares is only readable once its bytes are here, so a pointed-at one
    says that rather than showing an empty list — an absent answer and an answer of nothing
    are different, and only one of them is fixed by fetching.
    """
    lines = [
        f"{_schema_name(entry)} — {_schema_kind(entry)}.",
        paint(render_whois(entry.said), style),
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
        raise produce_errors.NOT_RETAINED(aid=getattr(facet, "group", facet).aid, said=query)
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
    standing = f"Standing, checked just now: {verdict.state}."
    if verdict.unwalked_edges is None:
        return standing
    # @8msd40ht. The caveat @7glgxqpp carries in the NAME of `unwalked_edges` reaches a program
    # and not a person, and before that node an edge-bearing credential REFUSED here — so a bare
    # standing line left the operator with less than they used to have. Stated as what heti did
    # not do, not as the section itself: a screen surfaces meaning, and the far node's SAID is
    # not what a human acts on. Deliberately unlike `rules`, which stays off this screen, because
    # a rules section is something the credential says and this is a limit on what heti checked.
    return (f"{standing} It chains to another credential, and I did not follow that chain — "
            "nothing here speaks for what it points at.")


def _credential_screen(box, facet, entry, name: str, style: Style) -> str:
    """One credential, whole: what is kept, who it is between, and where it stands.

    The SAID gets the same single line a schema's does and for the same reason (@52lcyt3r) —
    entviz's whois line ties this screen to the row it came from and carries the value whole.

    What the credential says is surfaced and never interpreted (@3pszqp): the fields it
    declares, in its own order, as text. An issuance time is shown only where the credential
    states one, attributed to it rather than asserted by heti.
    """
    lines = [
        f"{_schema_name(box.schema(said=entry.schema))} — a credential {name} "
        f"{'holds' if entry.role == produce.HELD else 'issued'}.",
        paint(render_whois(entry.said), style),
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
        return f"a {_multisig(facet)}, and {_taking_part(facet)}"
    if isinstance(facet, produce.OwnFacet):
        return "your own identifier"
    if facet.confirmed:
        return "somebody else's identifier, confirmed by you"
    return "somebody else's identifier, not yet confirmed"


def _whois_screen(facet, style: Style) -> str:
    """One entry, whole: the screen ``whois`` prints and ``resolve`` reuses.

    One line carries the identifier (@52lcyt3r): entviz's whois line — every cell in its own
    color, opening with the same four glyphs as the pill in a listing, so the eye ties the
    expansion to the row it came from — and after them a space and then the value entire.
    A second, bare copy stood here until 2026-08-22 on the argument that a whole-line drag
    would catch the glyph prefix; nobody copies that way, and the base64url word-boundary
    hazard the same argument named hits a bare line exactly as hard, so it fixed nothing.

    Each OOBI still gets a line to itself, having nothing to sit beside. The closing
    sentence is the corpus posture's standing caution, on every expansion rather than in a
    manual.
    """
    lines = [
        f"{_name(facet)} — {_kind(facet)}.",
        paint(render_whois(facet.aid), style),
    ]
    where = safe_all(facet.oobis)
    if where:
        lines.append(style.label("Reachable at:"))
        lines.extend(where)
    else:
        lines.append("No OOBIs are on record for it.")
    if isinstance(facet, produce.OwnFacet) and not facet.split:
        lines.append("not split: its next key can still be derived from this lockbox; "
                     "rotate it once to fix that.")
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
    session.recovery = None
    if prior is not None:
        prior.close()


def _recovery_for_act(session: Session) -> str:
    """Hold a code entered for this sitting, so a person types it once."""
    if session.recovery is not None:
        return session.recovery
    try:
        return session.console.ask_secret("Recovery code: ")
    except EOFError as failure:
        raise produce_errors.RECOVERY_REQUIRED() from failure
