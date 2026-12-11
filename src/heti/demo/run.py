"""The demo itself: three people, three lockboxes, one transcript.

Every act here goes through :func:`heti.tui.commands.run_line`. Nothing reaches around the
screens into the library, because the demo's whole claim is that a person at a terminal can do
this — a portrait of the user rather than of the product (`this.i` @5st68zfc). Where a command
asks a question, the answer comes from that party's scripted queue through the injected
``Console``, which is the same seam the TUI's own tests use.

**Three sessions at once, not one taking turns.** A person drives one lockbox; a *story* about
three people needs all three visible, and `open`/`close` churn between every act would bury the
plot. The transcript names whose terminal each line was typed at, so nothing about it implies one
person is doing all of it.

**Why every line runs on a thread.** ``run_line`` bridges to the library's async verbs with
``asyncio.run`` on the calling thread, so it cannot be awaited from a loop that is already
running — and the witnesses need that loop free to keep serving while a command waits on them.
So each line goes through ``asyncio.to_thread``, which is the shape
``tests/tui/test_network_commands.py`` already uses, and which is also what production looks
like: the REPL thread and a witness are different schedulers there too.
"""

from __future__ import annotations

import asyncio
import re
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path

from heti.testing import TemporaryWitnesses as Witnesses
from heti.tui.commands import run_line
from heti.tui.console import Console
from heti.tui.session import Session

from .delivery import Delivery
from .scrub import Scrub, residue

__all__ = ["Performance", "perform"]

_SHOWN_PASSCODE = re.compile(r"Your passcode is ([A-Za-z0-9_-]{21})\.")
"""How `create` shows the passcode it generated (`this.i` @58jdqk6c), read back to type it in."""

SCHEMA = {
    "$id": "",
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "title": "Club Membership",
    "description": "What a club says about one of its members.",
    "type": "object",
    "properties": {
        "a": {
            "type": "object",
            "required": ["grade", "since"],
            "properties": {
                "d": {"type": "string"},
                "i": {"type": "string"},
                "dt": {"type": "string"},
                "grade": {"type": "string", "title": "Grade",
                          "description": "Which tier of membership this is.",
                          "enum": ["gold", "silver", "bronze"]},
                "since": {"type": "string", "title": "Member since"},
                "sponsor": {"type": "string", "title": "Sponsor",
                            "description": "The identifier of whoever vouched for them."},
                "standing": {
                    "type": "object", "title": "Standing",
                    "required": ["paidUntil"],
                    "properties": {
                        "paidUntil": {"type": "string"},
                        "committees": {"type": "array", "items": {"type": "string"}},
                    },
                },
            },
        },
    },
}
"""Nested on purpose, now that the wizard walks a schema all the way down (@29fgxphv): an
object inside the attribute block, a list inside that, an enum to be advised on, and a field
whose value is an identifier so `<@alias>` has somewhere to be useful.

Still not the real GCD 3.0.0, and the reason is a different gap rather than this one: GCD
requires a rules block, `OwnFacet.issue` takes one as `rules=`, and `issue` does not collect
one. That is what stands between this demo and a real schema now."""


_ROLES = {"alice": "secretary", "bob": "member", "carol": "auditor"}
"""What each party's identifier is for, which is the one answer heti needs to name it.

Held here because it is needed twice and must agree: once when a party mints and heti composes
`me-<role>` for them, and once when everybody ELSE resolves them and composes
`<name>-<role>` for themselves. The two names are deliberately different strings — an alias is
creator-local, `me-member` means somebody different in every lockbox, and reusing the minter's
own label as everyone's label is the copy antipattern the convention names."""


@dataclass
class Party:
    """One person's terminal: a lockbox, a session, and the answers they are going to give."""

    who: str
    session: Session
    answers: deque = field(default_factory=deque)
    secrets: deque = field(default_factory=deque)


@dataclass
class Performance:
    """What a run produced: the transcript, and the facts a test can check independently."""

    transcript: str
    scrubbed: str
    parties: dict
    said: str | None = None
    """The credential the story is about, once it exists."""

    findings: dict = field(default_factory=dict)
    """Facts read out of the lockboxes DURING the run, not out of the transcript afterwards.

    This is the half that makes the golden file honest. A transcript agrees with whatever the
    code did, including whatever it did wrong, so the oracle needs something independent of
    rendering — and it has to be gathered here because the run closes every lockbox on its way
    out, exactly as the REPL does.
    """

    residue: tuple[str, ...] = ()
    """Values the scrub failed to take out. Non-empty means the transcript is not comparable
    across runs, whatever else it says."""

    surprises: tuple[str, ...] = ()
    """Every line that was refused without the story meaning it to be. Empty is the only
    acceptable value, and it is what makes this a usable oracle: the transcript alone would
    agree with a run in which half the acts failed."""


def _console(stream, party_answers: deque, party_secrets: deque, *,
             color: bool = False) -> Console:
    """A console over the shared transcript, answering from one party's own queues.

    ``color`` is the *delivery's*, which is the outer console's (@9ycr83cd): a demo watched at a
    terminal takes colour like every other screen, and a demo being compared against the golden
    takes none. Pinning it off here is what made a run at a terminal colourless whatever the
    terminal said.
    """
    return Console(
        out=stream, err=stream, color=color,
        ask=lambda prompt: _demo_answer(stream, prompt, party_answers),
        ask_secret=lambda prompt: _answered(stream, prompt, party_secrets, secret=True),
    )


def _demo_answer(stream, prompt: str, answers: deque) -> str:
    """Copy a newly shown passcode or recovery code back in the scripted create ceremony."""
    if prompt == "Type the passcode back: ":
        answers.append(_SHOWN_PASSCODE.findall(stream.getvalue())[-1])
    if prompt == "Type the recovery code back: ":
        found = re.findall(r"Your recovery code is ([0-9A-Z-]{39})\.", stream.getvalue())
        answers.append(found[-1])
    return _answered(stream, prompt, answers)


def _answered(stream, prompt: str, queue: deque, *, secret: bool = False) -> str:
    """Take the next scripted answer, and show the exchange the way a terminal would.

    A prompt and its answer are written into the transcript because a wizard whose questions
    were invisible would read as though the values appeared from nowhere. A secret is echoed as
    dots for the same reason a terminal does not echo it at all: what matters to a reader is
    that something was typed, not what.

    A question the story has no answer for is shown and left blank, and then reads as end of
    input — which is what a real console does when a piped script runs out, and what every
    screen that asks something already handles. The alternative was a crash from inside the
    queue, which would make the demo the one caller in heti that cannot survive a question it
    did not expect.
    """
    if not queue:
        stream.write(f"{prompt}\n")
        raise EOFError("the story has no answer for that question")
    given = queue.popleft()
    stream.write(f"{prompt}{'•' * len(given) if secret else given}\n")
    return given


class _Demo:
    """The run, with the state the acts thread through it."""

    def __init__(self, home: Path, delivery: Delivery | None = None) -> None:
        self.home = home
        self.delivery = delivery or Delivery.oracle()
        self.stream = self.delivery.transcript()
        self.scrub = Scrub()
        self.parties: dict[str, Party] = {}
        self.pool: Witnesses | None = None
        self.context: dict[str, str] = {}
        self.surprises: list[str] = []
        self.findings: dict = {}

    # --- the transcript's own furniture ---

    def act(self, title: str) -> None:
        self.stream.write(f"\n{'═' * 72}\n  {title}\n{'═' * 72}\n")

    def says(self, words: str) -> None:
        self.stream.write(f"\n{words}\n")

    async def typed(self, who: str, line: str, *, answers=(), secrets=(),
                    refused: bool = False) -> int:
        """One line, at one person's terminal, exactly as they would have typed it.

        `refused=True` marks a line the story means to be refused — a person meeting a
        guardrail is worth showing. Anything else that refuses is a SURPRISE and is recorded
        as one, because a demo that shrugs at a refusal is how a broken transcript ships
        looking finished. Twice while this was being written, a missing step turned an act
        into an error and the run still ended reporting success.
        """
        party = self.parties[who]
        party.answers.extend(answers)
        party.secrets.extend(secrets)
        shown = line.format(**self.context)
        self.stream.write(f"\n[{who}] heti> {shown}\n")
        status = await asyncio.to_thread(run_line, shown, party.session)
        if status != 0 and not refused:
            self.surprises.append(f"[{who}] {shown}")
            self.stream.write("  ^^ THIS WAS NOT SUPPOSED TO BE REFUSED.\n")
        return status

    def joins(self, who: str) -> Party:
        answers, secrets = deque(), deque()
        party = Party(who=who, answers=answers, secrets=secrets,
                      session=Session(console=_console(self.stream, answers, secrets,
                                                       color=self.delivery.color)))
        self.parties[who] = party
        return party

    def reads(self, who: str, alias: str):
        """A value the demo needs in order to type the next line.

        This is the one place the demo touches the library, and it is not performing an act:
        it is reading something the person can already see. `whois <alias>` prints an
        identifier's addresses on screen precisely so they can be copied, and every value
        taken this way is one a person would copy from the screen into the next command. The
        acts themselves all go through `run_line` without exception.
        """
        return self.parties[who].session.lockbox.facet(alias=alias)

    def name_holdings(self, who: str) -> None:
        """Name every credential this party has issued, and the registry each one carries.

        Keyed on a credential's `grade` — a value the story fixes — rather than on iteration
        order, which is not promised to be the same twice and would make the placeholders
        themselves a source of instability. A registry has no name of its own any more: it is
        made by issuing exactly one credential (`this.i` @7dcltme4), so it is named by the
        credential it carries, read from that credential's own `rd`.
        """
        from keri.core import serdering

        from heti.anchored import produce
        from heti.anchored.produce.credentials import _GENUS

        facet = self.parties[who].session.active
        for entry in facet.credentials(role=produce.ISSUED):
            grade = dict(entry.attributes).get("grade", "a")
            self.scrub.name(entry.said, f"the {grade} credential", drawn=True)
            # Every credential the story issues is registered, so each names its own registry.
            regid = serdering.SerderACDC(raw=entry.acdc[len(_GENUS):]).sad["rd"]
            self.scrub.name(regid, f"the {grade} credential's registry", drawn=True)

    # --- the story ---

    async def open_lockboxes(self) -> None:
        self.act("Three people, three lockboxes")
        self.says(
            "A lockbox is storage and never an interface. Each of these people is at their\n"
            "own terminal, driving their own lockbox, and heti moves nothing between them. "
            "A real lockbox shows its passcode and its recovery code once, so save both."
        )
        for who in ("alice", "bob", "carol"):
            self.joins(who)
            path = self.home / who
            self.scrub.name(str(path), f"{who}'s lockbox")
            await self.typed(who, f"create {path}")
            self.scrub.name(_SHOWN_PASSCODE.findall(self.stream.getvalue())[-1],
                            f"{who}'s passcode")
            self.scrub.name(self.parties[who].session.recovery, f"{who}'s recovery code")

    async def learn_witnesses(self) -> None:
        self.act("Learning where two witnesses live")
        self.says(
            "These witnesses are real: keripy's own, running in this process, doing real\n"
            "HTTP and real receipting. A witness is how anybody else can find an identifier,\n"
            "which is why the demo needs them before anyone can be introduced."
        )
        for which, aid in enumerate(self.pool.aids):
            self.scrub.name(aid, f"witness {which}", drawn=True)
        for who in ("alice", "bob", "carol"):
            for aid in self.pool.aids:
                await self.typed(who, f"witness {self.pool.oobi(aid)}")

    async def mint(self) -> None:
        self.act("An identifier each, witnessed by both")
        self.says(
            "heti has no witness posture of its own and computes no threshold, so the line\n"
            "says both. Nobody types an alias: heti asks what the identifier is for and\n"
            "composes the name from the answer, so each of these reads `me-…` — the\n"
            "convention's word for an identifier of one's own. The parts sit side by side with\n"
            "no word between them, which is the same in every language COIA speaks: `who`,\n"
            "then the role, then the context when there is one. Nobody asks for the `6` flag\n"
            "either: these witnesses die when the demo does, they say so about themselves in a\n"
            "message they sign, and an identifier inherits that from any witness that says it.\n"
            "So each name carries `6` — this belongs to a demo with no real-world\n"
            "consequences — and it will still say so wherever it travels."
        )
        designated = " ".join(f"--witness {aid}" for aid in self.pool.aids)
        for who, role in (("alice", "secretary"), ("bob", "member"), ("carol", "auditor")):
            await self.typed(who, f"mint --role {role} {designated} --toad 2")
            mine = f"me-{role},6"
            await self.typed(who, f"use {mine}")
            facet = self.reads(who, mine)
            self.scrub.name(facet.aid, f"{who}'s identifier", drawn=True)
            self.context[f"{who}_oobi"] = facet.oobis[0]
            self.context[f"{who}_alias"] = mine
            # What everybody ELSE will call them. A party names a contact for itself, and
            # reusing the minter's own label is the copy antipattern the convention names
            # (tick 34gd): `me-secretary` means something different in every lockbox, so
            # it is the one string that must not travel.
            self.context[f"{who}_seen"] = f"{who}-{role},60"

    async def introduce(self) -> None:
        self.act("Introductions, by resolving each other's addresses")
        self.says(
            "Resolving an address is what turns a stranger into a contact. Until it happens,\n"
            "one party cannot name another in any command at all.\n"
            "Each of them names the others for themselves — Alice's entry for Bob reads\n"
            "`bob-member`, not the `me-member` Bob calls himself. Each carries the\n"
            "`0` flag, because resolving proves an identifier's key history and nothing about\n"
            "who is holding the keys; nobody here says the address arrived over a channel they\n"
            "already trusted, so the doubt stays on the name where it travels. And each carries\n"
            "`6` as well, arrived at the same way the minters' own names did: the witnesses\n"
            "these identifiers designate say they are laboratory infrastructure, and that is a\n"
            "thing a party can learn about somebody else's identifier rather than only about\n"
            "its own."
        )
        # Every direction that any later act needs. Bob granting onward to Carol means Bob
        # must know Carol, which the first run of this demo missed — a party can only name
        # somebody it has resolved.
        pairs = (("alice", "bob"), ("alice", "carol"),
                 ("bob", "alice"), ("bob", "carol"),
                 ("carol", "alice"), ("carol", "bob"))
        for who, whom in pairs:
            await self.typed(
                who,
                "resolve {%s_oobi} --who %s --role %s"
                % (whom, whom.capitalize(), _ROLES[whom]),
            )

    async def learn_schema(self) -> None:
        self.act("A schema, because a credential has to be about something")
        self.says(
            "Fetching is a network act with a timing signal, so it belongs to a verb a person\n"
            "chose to run: `learn`. No other command ever fetches a schema behind your back."
        )
        from keri.core import scheming

        schemer = scheming.Schemer(sed=dict(SCHEMA))
        path = self.home / "membership.json"
        path.write_bytes(schemer.raw)
        self.scrub.name(str(path), "the schema file")
        self.scrub.name(schemer.said, "the schema", drawn=True)
        self.context["schema"] = schemer.said
        await self.typed("alice", f"learn {path}")
        await self.typed("alice", "schema {schema}")
        self.says(
            "Everyone who will check this credential needs the schema too, not just the issuer.\n"
            "Verifying refuses an ACDC whose schema is unknown — there is no way to judge what\n"
            "a credential says without the thing that says what it may say — so Bob and Carol\n"
            "learn it as well. The first run of this demo left that step out and Bob's `admit`\n"
            "refused, which is the protocol being right and the story being wrong."
        )
        for who in ("bob", "carol"):
            await self.typed(who, f"learn {path}")

    async def issue(self) -> None:
        self.act("A credential, in a registry of its own")
        self.says(
            "A registry is where an issuance is recorded, and later where a revocation would\n"
            "be. Alice owns none yet, and there is nothing for her to make first: issuing a\n"
            "credential makes a registry for that credential alone, so there is never a choice\n"
            "of where it lives, and its state is recorded blinded — readable by whoever is\n"
            "handed the credential, and by nobody who merely gathers the registry."
        )
        await self.typed("alice", "registries")
        self.says(
            "Issuing asks once per field the schema declares, in the schema's own order — all\n"
            "the way down. A nested block is offered before you are walked through it, a list\n"
            "asks how many first, and the path in each prompt says where you are. `<NOW>` and\n"
            "`<ME>` are macros; `?` at any prompt says what the field is. Nothing anchors until\n"
            "the review at the end, so a wrong answer costs a re-run and nothing else."
        )
        await self.typed(
            "alice", "issue {schema} --to {bob_seen}",
            answers=(
                "gold",             # grade — one of the enum it was offered
                "<NOW>",            # since — a macro, rather than typing a timestamp out
                "<ME>",             # sponsor — the identifier Alice is acting as
                "y",                # standing is optional, and this one is wanted
                "2027-01-01",       #   standing.paidUntil
                "2",                #   standing.committees — how many
                "rules",            #     [0]
                "events",           #     [1]
                "yes",              # the review, which is the last thing before anything anchors
            ),
        )
        from heti.anchored import produce

        (kept,) = self.parties["alice"].session.active.credentials(role=produce.ISSUED)
        self.context["said"] = kept.said
        self.name_holdings("alice")
        self.says("And now she owns one, made by the issuing and holding nothing else:")
        await self.typed("alice", "registries")

    async def hand_over(self) -> None:
        self.act("Handing it to Bob, and Bob taking it up")
        self.says(
            "heti carries nothing between parties. `grant` writes signed bytes into a file,\n"
            "and whatever moves that file is your own business — here, the demo moves it."
        )
        handed = self.home / "for-bob.cesr"
        receipt = self.home / "bobs-receipt.cesr"
        self.scrub.name(str(handed), "the grant file")
        self.scrub.name(str(receipt), "the receipt file")
        await self.typed("alice", f"grant {{said}} --to {{bob_seen}} {handed}")
        await self.typed("bob", f"admit {handed} --receipt {receipt}")
        from heti.anchored import produce

        held = self.parties["bob"].session.active.credentials(role=produce.HELD)
        self.findings["bob_holds"] = tuple(entry.said for entry in held)
        self.findings["receipt_bytes"] = receipt.stat().st_size
        await self.typed("bob", "credentials --held")
        await self.typed("bob", "credential {said}")

    async def present(self) -> None:
        self.act("Bob shows it to Carol, who is only checking")
        self.says(
            "Carol is not the issuee, so admitting verifies and keeps nothing. A log of\n"
            "presentations received would be a correlation store aimed at other people, so\n"
            "heti does not keep one — and the screen says which of the two just happened."
        )
        onward = self.home / "for-carol.cesr"
        self.scrub.name(str(onward), "the presentation file")
        await self.typed("bob", f"grant {{said}} --to {{carol_seen}} {onward}")
        await self.typed("carol", f"admit {onward}")
        from heti.anchored import produce

        self.findings["carol_keeps"] = len(
            self.parties["carol"].session.active.credentials(role=None)
        )
        await self.typed("carol", "credentials")

    async def issues_again(self) -> None:
        self.act("A second credential, and a second registry")
        self.says(
            "Issuing again does not put the new credential beside the first one. It gets a\n"
            "registry of its own as well, so nothing anybody gathers about one of Alice's\n"
            "credentials is read off the same chain as another's, and there is still nothing\n"
            "for her to choose."
        )
        # Last of Alice's own acts on purpose (~63dj). Once a second credential exists under the
        # same schema, `credentials --issued` has two rows whose words tie, and `_listing` breaks
        # that tie with store order — which is SAID order, and differs every run. That is a real
        # defect in the listing rather than in this demo, and the transcript should not be the
        # thing that has to work around it, so the read screens run before it exists.
        await self.typed(
            "alice", "issue {schema} --to {bob_seen}",
            answers=("bronze", "<NOW>", "", "", "yes"),
        )
        self.name_holdings("alice")

    async def revokes(self) -> None:
        self.act("Revoking, and who does not hear about it")
        self.says(
            "Revoking is the issuer's public word: an act in a registry anybody can gather.\n"
            "What it is not is a message. Nobody has conveyed the grown chain to Bob, so his\n"
            "own copy cannot read the revocation. It no longer reads as issued either: Alice's\n"
            "key history anchors an update his copy lacks, and that is enough to know it is\n"
            "stale. The screen says so rather than letting Alice believe Bob has been told."
        )
        await self.typed("alice", "revoke {said}")
        self.says("Alice's own copy reads the revocation, because revoking grew the chain "
                  "she retained:")
        await self.typed("alice", "credential {said}")
        self.says("Bob's cannot say revoked, because nothing reached him, and will not say "
                  "issued, because it can see that something did not:")
        await self.typed("bob", "credential {said}")

    async def declines(self) -> None:
        self.act("Refusing something, without saying why")
        self.says(
            "Alice hands the now-revoked credential to Carol. Admitting refuses it, which is\n"
            "the whole point of admitting. Spurning does not care: it checks no signature,\n"
            "gathers nothing and reaches no verdict, so refusing on your own policy never\n"
            "becomes a claim that the thing was invalid. You do not have to be able to verify\n"
            "something in order to say no to it."
        )
        offered = self.home / "for-carol-again.cesr"
        refusal = self.home / "carols-refusal.cesr"
        self.scrub.name(str(offered), "the second offer")
        self.scrub.name(str(refusal), "the refusal file")
        await self.typed("alice", f"grant {{said}} --to {{carol_seen}} {offered}")
        await self.typed("carol", f"admit {offered}", refused=True)
        await self.typed("carol", f"spurn {offered} --receipt {refusal}")

    async def look_around(self) -> None:
        self.act("What Alice can see afterwards")
        for line in ("identifiers", "contacts", "registries", "credentials --issued",
                     "pending"):
            await self.typed("alice", line)

    async def jointly(self) -> None:
        """The multisig act: two people holding one identifier, and issuing as it.

        Last on purpose, like `issues_again` before it, and for a different reason: it leaves
        Alice acting as the shared identifier rather than as herself, which every earlier act
        would have to work around.

        What this act can prove and what it cannot are both stated in the transcript, because the
        second half is the more interesting one. Two lockboxes, no shared state, and the same
        credential at both terminals is a real result — it is the ceremony agreeing. A third
        party checking that credential is what a demo would like to show next, and cannot: a
        credential a group issues cannot leave its members' lockboxes at all (tick `46gf`).
        """
        self.act("Two people, one identifier, and a credential neither issues alone")
        self.says(
            "A multisig identifier is one identifier that several people hold together. The\n"
            "screens say multisig, in that word, and every one of them also says how many\n"
            "other people hold it — so the word is never left to be read as shared keys."
        )
        proposal = self.home / "the-board.cesr"
        joined = self.home / "bobs-signature.cesr"
        for path, what in ((proposal, "the board's proposal"), (joined, "Bob's signature")):
            self.scrub.name(str(path), what)
        designated = " ".join(f"--witness {aid}" for aid in self.pool.aids)
        self.says(
            "The board's name is one Alice types rather than one heti composes, because a group\n"
            "is not somebody acting in a role — so it has no parts, and heti will never write a\n"
            "flag onto it. The `6` is hers: a person may put a flag on a name of their own, and\n"
            "this identifier belongs to a demo like every other one here."
        )
        await self.typed(
            "alice",
            f"multisig propose the-board,6 {proposal} --member {{alice_alias}} "
            f"--member {{bob_seen}} --threshold 2 {designated} --toad 2",
        )
        board = self.reads("alice", "the-board,6")
        self.scrub.name(board.aid, "the board's identifier", drawn=True)
        self.says(
            "Alice can already see what she is waiting on, and who she is waiting on it for.\n"
            "The queue is a read over what is in her own store — nothing polls, nothing has\n"
            "arrived, and nothing here is a message from Bob — and it groups what is in flight\n"
            "by whose move it is. A queue nobody looks at is the failure this replaces."
        )
        await self.typed("alice", "pending")
        self.says(
            "Bob reads the whole configuration before he signs anything. This is the screen\n"
            "the ceremony exists for: every member as his own lockbox knows them, the weight\n"
            "bound to each, and whether anybody's keys have moved since it was made."
        )
        await self.typed("bob", f"multisig review {proposal}")
        await self.typed("bob", f"multisig join {proposal} {joined}")
        self.says(
            "Both of them assemble, because both of them need the identifier in their own\n"
            "store. Assembling again with whatever signatures are in hand is what resuming\n"
            "is, so there is no separate command for it."
        )
        await self.typed("alice", f"multisig assemble the-board,6 {proposal} {joined}")
        await self.typed("bob", f"multisig assemble the-board,6 {joined} {proposal}")

        self.says(
            "Alice now acts as the board. Issuing on her own is refused — not because she may\n"
            "not, but because she cannot: the identifier commits only when enough of its\n"
            "members sign. The refusal names the ceremony that does it."
        )
        await self.typed("alice", "use the-board,6")
        await self.typed("alice", "issue {schema}", refused=True)

        await self.typed("bob", "use the-board,6")

        issuance = self.home / "the-boards-issuance.cesr"
        issuance_signed = self.home / "bobs-issuance-signature.cesr"
        for path, what in ((issuance, "the board's issuance proposal"),
                           (issuance_signed, "Bob's issuance signature")):
            self.scrub.name(str(path), what)
        self.says(
            "Issuing jointly asks Alice the same questions issuing alone asks her, and then\n"
            "writes a proposal instead of a credential. Nobody opens a registry first: the one\n"
            "entry Bob signs makes the credential's own registry and records it there, and the\n"
            "proposal carries that registry's secret sealed to each member's keys, so Bob can\n"
            "check that what would be recorded is the credential on his screen. What he reads\n"
            "before he signs is what is being attested and under which schema — the group's\n"
            "name goes on it as much as hers."
        )
        await self.typed(
            "alice", f"multisig issue {{schema}} {issuance} --to {{carol_seen}}",
            # Blank declines an optional block; anything else is taken as wanting it. The
            # nested walk has its own act earlier in the story, so this one stays flat.
            answers=("silver", "<NOW>", "", "", "yes"),
        )
        attested = self.parties["alice"].session.active.member.review_group(
            proposal=issuance.read_bytes(),
        )
        self.scrub.name(attested.said_acdc, "the board's credential", drawn=True)
        self.scrub.name(attested.regid, "the board's credential's registry", drawn=True)
        self.context["board_said"] = attested.said_acdc
        await self.typed("bob", f"multisig review {issuance}")
        await self.typed("bob", f"multisig join {issuance} {issuance_signed}")
        self.says(
            "What is in flight is not only inception. A credential act waits the same way, and\n"
            "the queue reads it out of the group's key state rather than out of the event —\n"
            "an interaction event carries no roster of its own to read."
        )
        await self.typed("alice", "pending")
        await self.typed(
            "alice", f"multisig assemble the-board,6 {issuance} {issuance_signed}",
        )
        await self.typed(
            "bob", f"multisig assemble the-board,6 {issuance_signed} {issuance}",
        )
        # Read from each lockbox's own parse of the artifact IT holds — Alice's proposal and
        # Bob's signature over it — so the finding is two parties agreeing rather than one file
        # being read twice.
        self.findings["jointly_issued"] = (
            attested.said_acdc,
            self.parties["bob"].session.active.member.review_group(
                proposal=issuance_signed.read_bytes(),
            ).said_acdc,
        )
        # And what each of them KEPT, read out of the two lockboxes rather than off a screen —
        # the rendering-independent half of tick `24mh`. Under the board at both terminals,
        # because there is no board lockbox for it to be under (@8qjtuw68).
        from heti.anchored import produce

        self.findings["jointly_kept"] = tuple(
            tuple(entry.said
                  for entry in self.reads(who, "the-board,6").credentials(role=produce.ISSUED))
            for who in ("alice", "bob")
        )
        self.says(
            "The credential is kept under the board rather than under Alice, so it is there to\n"
            "be looked at again — at her terminal and at Bob's, each of them holding a copy of\n"
            "their own. Nothing is stored in common; the two lockboxes agree because the two\n"
            "of them signed the same event, and for no other reason."
        )
        await self.typed("alice", "credentials --issued")
        self.says(
            "The same credential is on both screens, and neither terminal was told what the\n"
            "other did: each of them signed the same event, and that is the whole of how they\n"
            "arrived at one credential. What is left is showing it to somebody outside, which\n"
            "is the next act."
        )

    async def hands_it_over(self) -> None:
        """The board hands its credential to Carol, and Carol checks it.

        The act the whole multisig story was building towards, and the one that could not be
        written until signing as a group existed: before it, a credential a group issued could
        only ever be seen by its own members. Carol was never part of any of the ceremony, and
        her lockbox has to fetch the board's key history for itself before it can judge anything.

        It comes before `takes_back` because that revokes this very credential, and a handover
        of something already revoked would be a different story.
        """
        self.act("Handing it to somebody outside, and their checking it")
        self.says(
            "Handing a credential over is a fifth act with the same four steps. It has to be:\n"
            "a grant carries the group's endorsement on the message itself, so one member's\n"
            "signature is not the group's and Carol's lockbox would refuse it."
        )
        handover = self.home / "the-boards-grant.cesr"
        handover_signed = self.home / "bobs-grant-signature.cesr"
        for_carol = self.home / "carols-copy.cesr"
        for path, what in ((handover, "the board's grant proposal"),
                           (handover_signed, "Bob's grant signature"),
                           (for_carol, "the file Carol is sent")):
            self.scrub.name(str(path), what)
        board = self.reads("alice", "the-board,6")
        self.scrub.name(board.oobis[0], "the board's address")
        self.says(
            "Carol resolves the board first. She has never dealt with it — it is an identifier\n"
            "that did not exist when this story started — and until she has fetched its key\n"
            "history for herself there is nothing for her to check a signature against."
        )
        await self.typed("carol", f"resolve {board.oobis[0]} --alias the-board,6")
        await self.typed(
            "alice", f"multisig grant {{board_said}} --to {{carol_seen}} {handover}",
        )
        await self.typed("bob", f"multisig review {handover}")
        await self.typed("bob", f"multisig join {handover} {handover_signed}")
        await self.typed(
            "alice",
            f"multisig assemble the-board,6 {handover} {handover_signed} --out {for_carol}",
        )
        self.says(
            "And Carol takes it up. What she gets back names the BOARD as the party that\n"
            "handed it to her, proven against the board's key state as it is now — which is\n"
            "exactly the claim one member acting alone could never have made."
        )
        await self.typed("carol", f"admit {for_carol}")
        await self.typed("carol", "credentials --held")
        from heti.anchored import produce

        self.findings["carol_holds_the_boards"] = tuple(
            entry.said for entry in self.parties["carol"].session.active.credentials(
                role=produce.HELD,
            )
        )

    async def takes_back(self) -> None:
        """The group revoking what it jointly issued — the same four steps over a third artifact.

        Worth showing because it is the ceremony's shape holding across a *different kind* of
        act: an inception commits an identifier, an issuance commits a registry and its first
        state, and a revocation commits one more registry event. Propose, review, join, assemble
        does all of them.

        What the demo does NOT show is a departure. `--departing` needs a group whose survivors
        can be compared against its prior threshold, which in practice means three members
        rotating down to two (`tests/produce/test_grouping.py:1391`), and Carol's part in this
        story is the outside verifier — making her a member would cost the demo its third party.
        """
        self.act("Taking it back, together")
        self.says(
            "Revoking jointly is the same four steps again. The shape does not change with the\n"
            "kind of act: an inception commits an identifier, an issuance commits a registry\n"
            "and its first entry, and this commits one more entry. Nobody names the registry,\n"
            "because the credential has only the one."
        )
        revocation = self.home / "the-boards-revocation.cesr"
        revocation_signed = self.home / "bobs-revocation-signature.cesr"
        for path, what in ((revocation, "the board's revocation proposal"),
                           (revocation_signed, "Bob's revocation signature")):
            self.scrub.name(str(path), what)
        await self.typed(
            "alice",
            f"multisig revoke {{board_said}} {revocation}",
        )
        await self.typed("bob", f"multisig review {revocation}")
        await self.typed("bob", f"multisig join {revocation} {revocation_signed}")
        await self.typed(
            "alice", f"multisig assemble the-board,6 {revocation} {revocation_signed}",
        )
        await self.typed(
            "bob", f"multisig assemble the-board,6 {revocation_signed} {revocation}",
        )
        self.says(
            "And the board's own copy answers for it. Nothing about the credential was stored\n"
            "as a verdict when it was issued, so asking where it stands re-checks the registry\n"
            "here and now — which is the only reason the answer can have changed."
        )
        await self.typed("alice", "credential {board_said}")

    async def changes_hands(self) -> None:
        """The board rotating its keys — the ceremony over an establishment event.

        Last, because it moves key state: every member's own keys change first, which makes the
        group's committed keys stale, and rotating the group is what catches it up. Any earlier
        act would then be reasoning about a party whose keys had moved underneath it.

        This is also the only place the demo shows the queue's rotation row. The three kinds it
        now shows — an inception, a credential act and a key change — are three of the four the
        library builds; the fourth is a delegation approval, which has no multisig in it.
        """
        self.act("Changing the keys the board is held with")
        self.says(
            "A group's keys are its members' keys, so changing them starts with each member\n"
            "changing their own. Until the group rotates to catch up, what it commits is the\n"
            "keys its members used to hold."
        )
        await self.typed("alice", "rotate {alice_alias}")
        await self.typed("bob", "rotate {bob_alias}")
        self.says(
            "That is not enough on its own, and the refusal below says why better than this\n"
            "narration could. Rotating changes what a person's OWN lockbox knows; everybody\n"
            "else still holds the key they last fetched. So each of them has to go and look."
        )
        await self.typed(
            "alice",
            f"multisig rotate the-board,6 {self.home / 'too-early.cesr'} "
            f"--member {{alice_alias}} --member {{bob_seen}} --threshold 2",
            refused=True,
        )
        self.scrub.name(str(self.home / "too-early.cesr"), "a proposal never written")
        await self.typed("alice", "refresh {bob_seen}")
        await self.typed("bob", "refresh {alice_seen}")

        # Every key event the board has, named before the ceremony shows any of them. The
        # rotation review says which event it follows, and naming only THAT one would leave the
        # transcript incomparable the next time a screen mentioned a different one — the same
        # way adding an act once left a registry and a credential unnamed. Sweep, do not
        # remember.
        for event in self.reads("alice", "the-board,6").events():
            self.scrub.name(event.said, f"the board's key event {event.sn}", drawn=True)

        rotation = self.home / "the-boards-rotation.cesr"
        rotation_signed = self.home / "bobs-rotation-signature.cesr"
        for path, what in ((rotation, "the board's rotation proposal"),
                           (rotation_signed, "Bob's rotation signature")):
            self.scrub.name(str(path), what)
        await self.typed(
            "alice",
            f"multisig rotate the-board,6 {rotation} --member {{alice_alias}} "
            f"--member {{bob_seen}} --threshold 2",
        )
        self.says(
            "And the third kind of thing the queue knows how to show: a key change waiting on\n"
            "the people it would change."
        )
        await self.typed("alice", "pending")
        await self.typed("bob", f"multisig review {rotation}")
        await self.typed("bob", f"multisig join {rotation} {rotation_signed}")
        await self.typed(
            "alice", f"multisig assemble the-board,6 {rotation} {rotation_signed}",
        )
        await self.typed(
            "bob", f"multisig assemble the-board,6 {rotation_signed} {rotation}",
        )

    def story(self):
        """The acts, in order — the one place the shape of the whole thing is written down.

        A list rather than a run of ``await`` lines, because the boundary *between* two acts is
        where a person watching gets to stop, poke at what exists so far, and start it again
        (@8d6t375k). Written here it costs one loop; written into the acts it would cost a pause
        in every one of them, and an act that knew about the mode is exactly what @9ycr83cd
        rules against.
        """
        return (
            self.open_lockboxes,
            self.learn_witnesses,
            self.mint,
            self.introduce,
            self.learn_schema,
            self.issue,
            self.hand_over,
            self.present,
            self.revokes,
            self.declines,
            self.look_around,
            self.issues_again,
            self.jointly,
            self.hands_it_over,
            self.takes_back,
            self.changes_hands,
        )

    def close(self) -> None:
        """Every lockbox shut, whatever happened — the REPL's own guarantee."""
        for party in self.parties.values():
            if party.session.lockbox is not None:
                party.session.lockbox.close()


async def perform(*, home, witnesses: int = 2, delivery: Delivery | None = None) -> Performance:
    """Run the whole demo under `home`, and hand back the transcript and the facts.

    Returns rather than prints, so the same run serves all three of the demo's jobs: something
    to watch, something that ships, and something a test can assert against
    (`this.i` @5st68zfc). The caller decides what to do with the transcript.

    ``delivery`` is the only thing that says which of the two modes this is (@9ycr83cd), and its
    default is the oracle's: what CI runs, and what `docs/demo-transcript.txt` is generated from.
    A watched run streams every line as it happens, pauses between the acts below, and can be
    told to stop at one of those boundaries so an experiment happens inside the story rather than
    only after it.
    """
    home = Path(home)
    home.mkdir(parents=True, exist_ok=True)
    delivery = delivery or Delivery.oracle()
    demo = _Demo(home, delivery)
    demo.pool = await Witnesses(count=witnesses).start()
    try:
        for which, act in enumerate(demo.story()):
            if which and not await delivery.boundary():
                demo.says("— stopped here, at your request. Everything so far is left "
                          "behind, exactly as it stands.")
                break
            await act()
    finally:
        demo.close()
        await delivery.hold(demo.pool, demo.home)
        await demo.pool.stop()
    transcript = demo.stream.getvalue()
    scrubbed = demo.scrub(transcript)
    return Performance(
        transcript=transcript,
        scrubbed=scrubbed,
        parties=demo.parties,
        said=demo.context.get("said"),
        surprises=tuple(demo.surprises),
        residue=residue(scrubbed),
        findings=demo.findings,
    )
