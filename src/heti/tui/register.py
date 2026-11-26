"""The user register: what a person reads where the library speaks to a developer.

A library and a screen have different readers, and both are right to use their own words. The
library's own reader is a programmer, so its prose stays developer-facing and unchanged — it
says a lockbox holds no *facet* like that, and rewording the source to spare a distant surface
would only make the message worse for the audience actually reading it. What a person sees
instead is re-rendered here, in the words the interface already uses: *identifier*, *contact*,
*alias* (docs/tui-design.md §5).

**The symbolic code is the join.** A refusal is looked up by its code and re-rendered from the
*named values* the code declares, never by editing or patching the sentence the library already
rendered — that would break on the first rewording, on pluralization, and on every language
that is not English (``dev/standards/error-handling.md`` §"Two audiences").

**This table is the shape a localization catalog has**, and that is a literal claim rather than
an aspiration: it is data keyed by code string, one :class:`Wording` of three templates per
entry, and there is no logic inside an entry. A catalog for another language is this same dict
with another language's strings in it, and nothing else about this module changes.

**An untranslated code degrades; it does not fail.** A code with no entry falls through to the
library's own sentence, which is complete and correct if not person-facing. Which codes must
have an entry is a test — ``tests/tui/test_register.py`` enumerates the ones a typed command
can actually reach — so a newly minted refusal arriving on a screen untranslated is caught here
rather than by the person who hits it.
"""

from __future__ import annotations

from dataclasses import dataclass

from heti.tui.safe import safe

__all__ = ["REGISTER", "Wording", "reword"]


@dataclass(frozen=True)
class Wording:
    """One code's prose for a person: a title, a detail template, and one line of remedy.

    The same three parts :class:`~heti.errors.ErrorCode` carries, so the two are interchangeable
    at the renderer. ``detail`` may be omitted where the title already says the whole of it, and
    the title then stands in — the rule ``BakoboError`` follows, which keeps the renderer from
    printing one sentence twice. ``hint`` is not optional here: a screen that refuses without
    saying what to type next is the cost-shifting the error standard exists to refuse.

    Both templates are filled from the *named values* of the error being reworded, so a hint can
    name the person's own path, alias or threshold back to them.
    """

    title: str
    detail: str | None = None
    hint: str = ""


REGISTER: dict[str, Wording] = {
    # --- getting into a lockbox ---

    "e.id.invalid.passcode.f": Wording(
        title="That passcode doesn't open this lockbox.",
        hint="I won't tell you whether it was wrong, empty or too short, because that would "
             "tell somebody guessing which half of the guess to keep. Run `open <path>` again "
             "to try another one.",
    ),
    "e.input.range.passcode.f": Wording(
        title="That passcode is too short to protect a lockbox, so I won't build one around it.",
        detail="A passcode needs at least {floor} characters and yours has {length}.",
        hint="Run `create <path>` again with a longer one. I check this only when a lockbox is "
             "made, because that is the one moment the choice is still free.",
    ),

    # --- the lockbox's own condition ---

    "e.state.conflict.lockbox.exists.f": Wording(
        title="There is already a lockbox there, and I won't write over anybody's keys.",
        detail="A lockbox is already at {path}. Keys that get written over are gone for good, "
               "and so is every identifier they controlled.",
        hint="Open that one with `open {path}`, or run `create` again naming a path that holds "
             "nothing.",
    ),
    "e.state.conflict.lockbox.open.f": Wording(
        title="That lockbox is already open here, and opening it twice could destroy its keys.",
        detail="The lockbox at {path} is open in this session already. A second way into one "
               "set of keys can leave the identifiers in it unable to rotate, silently.",
        hint="You are already working in that lockbox, so carry on — or `open <path>` a "
             "different one.",
    ),
    "e.state.conflict.lockbox.held.f": Wording(
        # The library's reader is told a home is three environments with no atomicity between
        # them, which is the true reason and is a developer's sentence. A person is told the
        # consequence, in the words this interface already uses for it: identifiers that cannot
        # rotate. Neither says "corrupted", because LMDB's documentation refutes that (@43f5l56f).
        title="Another program on this machine has that lockbox open.",
        detail="The lockbox at {path} is held by {holder}. Two programs working in one lockbox "
               "at once can leave the identifiers in it unable to rotate, silently — and there "
               "is no getting that back.",
        hint="Stop that program and try again. If it is a service you meant to leave running, "
             "it has the lockbox until you stop it.",
    ),
    "e.state.missing.lockbox.f": Wording(
        title="There is no lockbox where you pointed me.",
        detail="I found no lockbox at {path}: {found}.",
        hint="This is not about your passcode — nothing there ever asked for one. Check the "
             "path, or make a lockbox there with `create <path>`.",
    ),
    "e.state.missing.parent.f": Wording(
        title="The directory that would hold this lockbox isn't there, and I won't quietly "
              "build one.",
        detail="I would have to create {parent} first, and silently building a path is how "
               "keys end up somewhere nobody meant to put them.",
        hint="Create {parent} yourself and run `create` again, so where your keys live stays "
             "your decision.",
    ),

    # --- the world outside, which decides some of this and tells me in its own words ---

    "e.env.filesystem.f": Wording(
        title="Your computer refused to read or write there, and that isn't mine to overrule.",
        detail="The operating system refused at {path}: {cause}.",
        hint="Those are the operating system's own words. Check that the path is spelled the "
             "way you meant, that you are allowed to write there, and that the disk has room.",
    ),
    "e.env.filesystem.remote.f": Wording(
        title="That folder is on a network drive, and I won't keep your keys on one.",
        detail="{path} is on {kind}. The database that holds your keys can be damaged when it "
               "lives on a network drive, so I stopped.",
        hint="Pick a folder on a disk inside this computer. A FUSE folder is refused even when "
             "it is local, because I can't tell it apart from one that isn't.",
    ),
    "e.feature.unsupported.permissions.filesystem.f": Wording(
        title="That disk can't keep your keys private, so I didn't restore the lockbox there.",
        detail="The disk holding {path} doesn't keep file permissions, so the restored keys "
               "would be readable by everyone who uses this computer.",
        hint="Restore onto your computer's own disk, or a drive formatted for Linux or macOS. "
             "FAT and exFAT drives can't keep a file private.",
    ),
    "e.env.filesystem.unverified.f": Wording(
        title="I couldn't tell whether that folder is on this computer's own disk, so I "
              "stopped.",
        detail="I could not tell whether {path} is on a local disk: {cause}.",
        hint="Your keys must not live on a network drive, and when I can't check, I refuse "
             "rather than guess.",
    ),

    # --- finding the identifier you named ---

    "e.state.missing.facet.f": Wording(
        title="I don't know any identifier by that name.",
        detail="This lockbox holds no identifier {addressed}.",
        hint="`identifiers` lists your own, `contacts` lists everybody else's, and "
             "`find <text>` searches both.",
    ),
    "e.state.conflict.alias.f": Wording(
        title="More than one identifier answers to that alias, so I won't guess which you meant.",
        detail="{count} identifiers in this lockbox answer to the alias {alias}.",
        hint="Run `find {alias}` to see them, then name the one you want by its full "
             "identifier — or give one of them a name of its own with `rename`.",
    ),

    # --- the witnesses you named, judged before anything permanent is written ---

    "e.input.format.witness.aid.f": Wording(
        title="One of the witnesses you named isn't a well-formed identifier.",
        detail="{given} is not an identifier I can read, so I stopped before creating anything.",
        hint="Name a witness by an alias this lockbox knows, or by its full identifier. If a "
             "URL is all you have, run `witness <url>` first: it prints the identifier to use "
             "here.",
    ),
    "e.input.format.witness.trans.f": Wording(
        title="That witness can change its keys, and a witness has to be one that never can.",
        detail="{aid} can rotate its keys. A witness's confirmation is only worth something "
               "because anyone can tell from the identifier alone which key signed it, and "
               "rotating destroys that.",
        hint="The identifier itself says which kind it is, which is how I can refuse this "
             "without asking anybody. Check that you named the witness and not the party it "
             "witnesses for.",
    ),
    "e.input.format.witness.dup.f": Wording(
        title="You named the same witness more than once, and I won't count it twice.",
        detail="{aid} appears more than once in what you typed. Counted twice, one machine "
               "would appear to meet a bar that is meant to take several.",
        hint="Name each witness once, and say separately with `--toad <n>` how many of them "
             "have to answer.",
    ),
    "e.input.format.witness.absent.f": Wording(
        title="You asked me to drop a witness this identifier doesn't have.",
        detail="{aid} is not one of the witnesses this identifier uses now, so there is "
               "nothing there to drop.",
        hint="Only a witness an identifier already uses can be dropped. Leave it out of "
             "`--cut`, or say `--add` instead if adding it is what you meant.",
    ),
    "e.input.format.witness.overlap.f": Wording(
        title="You asked me to drop and add the same witness at once.",
        detail="{aid} is in both `--cut` and `--add`, and what that would leave behind depends "
               "on an order neither of us should be relying on.",
        hint="If you meant to keep it, leave it out of both.",
    ),
    "e.input.range.toad.f": Wording(
        title="That number of witness receipts doesn't fit the witnesses you named.",
        detail="You asked for {toad} receipts on each event and named {count} witnesses. It "
               "has to be at least one and no more than the number you named — or nought "
               "exactly when you name no witnesses at all.",
        hint="Say the number with `--toad <n>`. If you were cutting witnesses, the number you "
             "had before is carried forward, so lower it in the same command.",
    ),
    # --- writing an identifier down, where there is nothing to fetch ---

    "e.input.format.contact.aid.f": Wording(
        title="That isn't an identifier I can read, so there is nothing to write down.",
        detail="{given} isn't a well-formed identifier, and nothing was written down.",
        hint="Copy the whole value the other party showed you, never a piece of it. An address "
             "goes to `resolve <url>` instead.",
    ),
    "e.input.format.contact.trans.f": Wording(
        title="That identifier can change its keys, so writing it down on its own would tell "
              "me nothing about it.",
        detail="{aid} can change its keys, so what makes it trustworthy is its history rather "
               "than the value itself, and I have none of that history here.",
        hint="Run `resolve <url>` with an address for it instead. Writing an identifier down on "
             "its own is for one whose keys can never move, such as a witness.",
    ),

    "e.state.missing.endpoint.f": Wording(
        title="I don't know where to reach one of the witnesses you named, so I won't record it.",
        detail="I have no address for the witness {aid}. Knowing which witness it is says "
               "nothing about where it lives, and a witness I can't reach can never sign off "
               "on anything you do.",
        hint="Run `witness <url>` for that witness first. Naming a witness is permanent, so "
             "this is far cheaper to settle now than afterwards.",
    ),

    # --- what an identifier's own history allows ---

    "e.state.conflict.abandoned.f": Wording(
        title="That identifier was abandoned, so nothing more can go into its key history.",
        detail="{aid} gave up its future keys at sequence number {sn}. From that point on no "
               "further key event is allowed in its history — not by you, not by anybody.",
        hint="It can still sign, and everything it did stays on record. What is gone for good "
             "is the ability to add to it. `identifiers` lists the others you hold.",
    ),
    "e.proof.rotation.digest.f": Wording(
        title="The keys in this lockbox aren't the ones that identifier promised to move to, "
              "so I won't rotate it.",
        detail="When {aid} last rotated it committed, in public and permanently, to the next "
               "keys it would use. What is stored here doesn't match that promise, so any "
               "rotation I wrote would be refused by everyone who checked it.",
        hint="Keys saved here have drifted from that identifier's public history — usually a "
             "restore from an older copy, or one lockbox used from two places at once. "
             "Retyping cannot fix it; find the copy that holds the promised keys.",
    ),
    "e.state.pending.witness.r": Wording(
        title="Too few witnesses have signed off on that identifier's latest key event so far.",
        detail="{aid}'s latest key event is still short of the witness receipts its own owner "
               "asked for.",
        hint="The event is on record here either way. Run `publish <alias>` to ask its "
             "witnesses again once they are reachable; if the identifier is not yours, that "
             "is the other party's to do.",
    ),

    # --- learning about somebody else ---

    "e.env.oobi.timeout.r": Wording(
        title="The address you gave me didn't answer, so I learned nothing from it.",
        detail="{oobi} did not answer ({cause}), so I know no more about who lives there than "
               "before.",
        hint="Nothing was written down either way, so trying again costs you nothing. Check "
             "that the address is right and that you can reach the network — one that is "
             "unreachable now may answer later.",
    ),
    "e.state.conflict.facet.mine.f": Wording(
        title="That is one of your own identifiers, so I won't also file it as somebody else's.",
        detail="{aid} is an identifier you control. An entry is yours or another party's and "
               "never both, and filing your own as a stranger would put you in your own "
               "contacts.",
        hint="`identifiers` lists the ones you hold, and `whois <alias>` shows any of them "
             "whole.",
    ),
    "e.state.pending.corroboration.r": Wording(
        title="Too few of that identifier's own witnesses answered, so I won't write down what "
              "I found.",
        detail="{answered} of the {threshold} witnesses that {aid} relies on answered about "
               "it, which is fewer than its own owner asked for. I had no way to reach: "
               "{unreachable}.",
        hint="Nothing was recorded either way, so asking again is safe. Where a witness is "
             "listed as out of reach, run `witness <url>` for that witness first — only a "
             "witness can publish its own address, so a newly added one may be unknown to "
             "everybody else.",
    ),
    "e.state.missing.oobi.f": Wording(
        title="I have no address for that identifier, so there is nothing to fetch.",
        detail="{aid} was written down rather than resolved, and I hold no address for it.",
        hint="Run `resolve <url>` once somebody gives you an address for it. Until then there "
             "is nowhere to ask, and asking again would reach the same nowhere.",
    ),
    "e.state.missing.kel.r": Wording(
        title="I don't hold enough of that identifier's key history to answer, so fetching "
              "more may settle it.",
        detail="What I have for {aid} doesn't reach far enough.",
        hint="Nothing is wrong with what you typed. Run `resolve <url>` for a party this "
             "lockbox doesn't know yet, or `refresh <alias>` for one it does.",
    ),
    "e.state.conflict.duplicity.f": Wording(
        title="That identifier's key history contradicts itself, so I can't take anything "
              "from it.",
        detail="Two different, properly signed events both claim sequence number {sn} in the "
               "key history of {aid}, and no rule decides between them.",
        hint="This is a finding about whoever controls that identifier rather than a problem "
             "with what you typed, and no amount of fetching will unfork a history. The "
             "identifier named may not be the one you asked about: a fork in a delegator's "
             "history spoils the identifiers it delegates just as surely.",
    ),

    # --- schemas: the two states one can be in, and the ways of reaching neither ---

    "e.state.missing.schema.f": Wording(
        title="I don't know any schema by that name.",
        detail="This lockbox holds nothing for the schema {said}: no bytes, and nowhere to "
               "fetch them from.",
        hint="`schemas` lists every one this lockbox knows about. `learn <file>` takes a schema "
             "from a file on this machine, and `learn <url>` fetches one from an address.",
    ),
    "e.input.format.schema.f": Wording(
        title="That is not a schema I can store, because it doesn't name itself.",
        detail="I could not accept it ({cause}). A schema carries its own SAID inside it, "
               "computed over itself, which is what makes the name tamper-evident.",
        hint="Whoever published the schema is the one who can fix this — a schema whose name "
             "isn't computed from its own bytes is one nobody could safely issue under. Check "
             "that the file is the whole schema and nothing has been edited since it was made.",
    ),
    "e.input.range.issuance.f": Wording(
        title="Those answers are more than one credential can hold, so nothing was issued.",
        detail="Together they come to more than {limit} {measure}, which is the most I will put "
               "into a single credential.",
        hint="One of the answers is probably a whole document or image pasted in. A credential "
             "should name a large thing by its digest or address, not carry it.",
    ),
    "e.proof.schema.said.f": Wording(
        title="That address served a different schema from the one you asked for, so I stored "
              "nothing.",
        detail="I asked {oobi} for the schema {asked} and it answered with {served}.",
        hint="The bytes that came back name themselves honestly; they are simply not the schema "
             "you wanted. If {served} is the one you meant, run `learn` again naming that SAID. "
             "Otherwise whoever gave you the address has pointed it at the wrong thing.",
    ),

    # --- credentials: what an identifier keeps, and where one of them stands ---

    "e.state.missing.credential.f": Wording(
        title="That identifier keeps no copy of that credential, so there is nothing to show.",
        detail="Nothing is kept under {said} for {aid}. What credentials are kept is a matter "
               "for each identifier separately, so one you hold as somebody else is not this "
               "one's to answer for.",
        hint="`credentials` lists every one the identifier you are acting as keeps; `use "
             "<alias>` switches to another. A credential that was forgotten has to be sent to "
             "you again by whoever still holds it.",
    ),
    "e.state.conflict.acdc.revoked.f": Wording(
        title="That credential has been revoked, so I won't tell you it is good.",
        detail="The registry {regid} records {said} as revoked, which is the issuer saying in "
               "public that it no longer stands behind it.",
        hint="Nothing you or I can do un-revokes a credential; only its issuer issuing a new "
             "one would. What is kept here is untouched, and `credential {said}` still shows it.",
    ),
    "e.state.pending.observation.r": Wording(
        title="What I know of that issuer's key history is older than I am willing to conclude "
              "from.",
        detail="I last heard about {aid}'s keys {age} seconds ago, the bound in force is "
               "{recency} seconds, and its witnesses gave me nothing fresher just now.",
        hint="Nothing is wrong with what you typed, and a witness answering clears it. Try "
             "again when you can reach the network.",
    ),

    # --- the multisig ceremony, which every member runs the same way ---

    "e.feature.unsupported.threshold.nested.f": Wording(
        title="That threshold has clauses inside clauses, and I won't build a multisig "
              "identifier from one.",
        detail="The threshold {threshold} puts a list inside a list. A threshold here is a "
               "number of members, or one weight for each of them, and nothing else.",
        hint="Give `--threshold` a whole number like 2, or one weight per member like "
             "[\"1/2\", \"1/2\"] — which is how a real vLEI configuration writes a "
             "two-of-two.",
    ),
    "e.input.format.member.dup.f": Wording(
        title="You named the same member more than once, and I won't count one key-holder "
              "twice.",
        detail="{aid} appears more than once among the members. Counted twice it would meet "
               "a threshold one key-holder cannot meet alone.",
        hint="Name each member once with `--member`, and say separately with `--threshold "
             "<n>` how many of them have to sign.",
    ),
    "e.input.format.member.absent.f": Wording(
        title="That configuration doesn't name the identifier you are acting as, so there is "
              "nothing in it for you to sign.",
        detail="{aid} is not among the members {roster}. A member the configuration leaves "
               "out contributed no key to it, so there is no place for its signature.",
        hint="`--member` takes every member, the one you are acting as included. If somebody "
             "sent you this, `use <alias>` to act as the identifier they named, or ask them "
             "for a configuration that names you.",
    ),
    "e.input.format.member.keys.f": Wording(
        title="One of the members you named holds more than one key, so it cannot contribute "
              "one.",
        detail="{aid} has {count} signing keys of its own right now, and a multisig "
               "identifier takes exactly one key from each of its members.",
        hint="This is what stops a multisig identifier being a member of another one. Name "
             "one of its own members to `--member` instead, or an identifier with a single "
             "key.",
    ),
    "e.input.range.sith.f": Wording(
        title="That threshold cannot be met by the members you named.",
        detail="A threshold of {sith} cannot be met by {count} members.",
        hint="Say it with `--threshold <n>`: at least one, and no more than the number of "
             "members you named. With weights, give exactly one weight per member. A "
             "threshold nobody could ever meet would also be one nobody could ever rotate "
             "out of.",
    ),
    "e.input.format.proposal.f": Wording(
        title="That file isn't a proposal I can read, so I stopped before deriving anything.",
        detail="I could not read a proposal out of what you handed me ({cause}).",
        hint="The file you want is the one somebody's `multisig propose` wrote, or the one "
             "their `multisig join` handed back. Ask them to send it again exactly as it was "
             "written.",
    ),
    "e.state.conflict.gid.f": Wording(
        title="That signature is for a different identifier, so I won't fold it into this "
              "one.",
        detail="The signature names {named} and this ceremony is about {gid}. Folding it in "
               "would put a member's endorsement of one configuration onto another one.",
        hint="Check which file belongs to which ceremony, and run `multisig assemble` again "
             "naming the files the members sent for this proposal.",
    ),
    "e.state.conflict.member.moved.f": Wording(
        title="A member's keys have moved since this configuration was made, so it derives "
              "nothing now.",
        detail="{aid} committed the key {pinned} to this configuration and its key is "
               "{current} now. The identifier comes from the members' keys, so everybody "
               "holding this configuration would now derive a different one.",
        hint="Nothing repairs a configuration already in circulation: somebody has to run "
             "`multisig propose` again and send the new file round. `multisig review <file>` "
             "shows which member moved.",
    ),
    "e.state.pending.signatures.r": Wording(
        title="That identifier's members haven't finished signing, so it has no key state to "
              "answer from.",
        detail="{aid} is still short of the signatures its own configuration asks for, so "
               "there is no key history to read yet.",
        hint="The next move is the other members'. When their files arrive, run `multisig "
             "assemble <alias> <proposal-file> <signature-file>...` again — assembling again "
             "is how a ceremony resumes.",
    ),

    # --- the same ceremony over a rotation, where a member's own place is what moves ---

    "e.input.format.member.leaving.f": Wording(
        title="You named the same member as both staying and leaving, so I can't tell which you "
              "meant.",
        detail="{aid} is in the roster this rotation sets and is also named with `--departing`. "
               "A member either keeps the right to take the identifier forward or gives it up, "
               "and it cannot do both in one change.",
        hint="`--member` is who remains afterwards, so leave a departing member out of it. Their "
             "key is added for them, carrying no weight, which is what lets their own commitment "
             "count on the way out.",
    ),
    "e.input.format.member.leaver.f": Wording(
        title="You asked somebody to leave who holds nothing here to give up.",
        detail="{aid} is not one of the members who can take {gid} forward, so there is nothing "
               "for it to hand over.",
        hint="Somebody who was never a member, or who is already out, cannot be asked to leave "
             "again. `multisig review <file>` on the identifier's latest change shows who holds "
             "what.",
    ),
    "e.input.range.roster.f": Wording(
        title="That change would leave nobody able to take the identifier forward, which ends it "
              "for good.",
        detail="Every one of {gid}'s members is named as leaving, so nothing would be committed "
               "to next. An identifier with no next keys can never have another key event of any "
               "kind, by anybody.",
        hint="That is a one-way door with no undo anywhere, so it is not something to reach by "
             "getting a roster wrong. Leave at least one member in `--member`.",
    ),
    "e.state.pending.member-keys.r": Wording(
        title="The members haven't rotated their own identifiers yet, so this one cannot change "
              "its keys.",
        detail="A multisig identifier's new keys are its members' current keys, and {gid} "
               "committed to the keys they promised to move to next — so until enough of them "
               "have rotated, there is nothing to move to. Still offering the key they "
               "contributed before: {count}, starting with {lagging}.",
        hint="Each member named runs `rotate <alias>` on their own identifier, and everybody "
             "else runs `refresh <alias>` for them so the change is visible here. Then try this "
             "again.",
    ),
    "e.state.conflict.ejection.f": Wording(
        title="That change drops a member the identifier cannot afford to lose this way.",
        detail="Leaving {count} member(s) out of {gid}'s new roster — the first being {absent} — "
               "means their promise about the next keys is never used, and what is left cannot "
               "meet the bar the identifier itself set for changing its keys.",
        hint="Ask them to leave instead: name them with `--departing` and their key is carried "
             "at no weight, so their own promise counts on the way out. That takes one change "
             "and their signature; dropping them without it takes two.",
    ),
    "e.state.conflict.prior.f": Wording(
        title="That change follows an event this identifier has already moved past, so I won't "
              "sign it.",
        detail="It follows {named} at position {sn}, and {gid}'s history is at {current} now. A "
               "signature on it would be a signature on something nobody could ever accept.",
        hint="Usually it means somebody assembled a different change while this file was going "
             "round. Nothing repairs the file: whoever proposed it runs `multisig rotate` again "
             "and sends the new one.",
    ),
    "e.state.conflict.derivation.f": Wording(
        title="I work out a different event from that file, so signing it would split the "
              "identifier in two.",
        detail="The change I was handed is {named}, and the same settings produce {mine} here. "
               "Two different events under {gid} would each collect signatures with nothing on "
               "screen to show the split, because a change of keys leaves the identifier itself "
               "the same.",
        hint="Ask whoever sent it what their copy says, and agree on one file before anybody "
             "signs. This is checked rather than discovered because there would be no other "
             "sign of it.",
    ),

    # --- the same ceremony over an issuance and a revocation ---

    "e.state.conflict.act.diverged.f": Wording(
        title="You have already signed a different act at that point, so signing this one would "
              "split the identifier in two.",
        detail="This identifier has already signed {mine} at that point in {gid}'s history, and "
               "this file is {named}. Two acts in one place would each collect signatures with "
               "nothing to show the split.",
        hint="Two members proposing at the same moment is the ordinary way this happens. Agree "
             "with them on which file to use, and everybody assembles that one.",
    ),
    "e.state.conflict.registry.gid.f": Wording(
        title="That file's two halves name different registries, so I won't act on it.",
        detail="It names the registry {named} and the event inside it belongs to {found}. Acting "
               "on it would add to a record this ceremony was never about.",
        hint="Nothing is wrong with what you typed. Ask whoever sent the file to send the one "
             "they meant — a file naming the wrong registry is otherwise well-formed, and only "
             "its subject is wrong.",
    ),
    "e.state.conflict.seal.f": Wording(
        title="That file commits to something other than what it shows you, so I won't sign it.",
        detail="The event it asks you to sign commits to {sealed}, and the file carries "
               "{carried}. Signing it would put your name to something you were never shown.",
        hint="This is the check everything else here rests on, so treat a file that fails it as "
             "one to ask about rather than retry. Nothing was written, and nothing was signed.",
    ),
    "e.state.missing.salt.sealed.f": Wording(
        title="That file is locked so that you can't read what it commits to, so I won't sign it.",
        detail="It carries the record's secret sealed to its members' keys, and none of the "
               "copies opens with yours. Without it, nothing shows what the record would say.",
        hint="If you changed your keys after the file was made, ask whoever sent it to make a "
             "new one now that they know your new keys. Nothing was written, and nothing was "
             "signed.",
    ),
    "e.state.conflict.blind.proposal.f": Wording(
        title="That file says one thing and commits to another, so I won't sign it.",
        detail="It names {said} as {state}, and the record it asks you to sign does not commit "
               "to that.",
        hint="Treat a file that fails this as one to ask about rather than retry. Nothing was "
             "written, and nothing was signed.",
    ),
    "e.state.missing.issuance.f": Wording(
        title="That registry doesn't say it stands behind that credential, so there is nothing "
              "to take back.",
        detail="The registry {regid} does not currently attest {said}. Taking back something it "
               "never said would be recording a change that never happened.",
        hint="Check the SAID against `credentials --issued`.",
    ),
    "e.state.conflict.revoked.f": Wording(
        title="That credential is already revoked, so there is nothing left to do to it.",
        detail="The registry {regid} already records {said} as revoked, and saying so twice adds "
               "nothing anybody reads.",
        hint="Nothing un-revokes a credential; only issuing a new one would. `credential {said}` "
             "shows where this one stands.",
    ),
    "e.input.format.schema.dialect.f": Wording(
        title="That schema is written for an older JSON Schema, so I won't check credentials "
              "against it.",
        detail="The schema {said} declares $schema {dialect}, and credentials may only use JSON "
               "Schema 2020-12.",
        hint="Whoever published the schema is the one who can fix this, by publishing it again "
             "for JSON Schema 2020-12. Its name is computed from its bytes, so this copy cannot "
             "be edited into a good one.",
    ),
    "e.input.format.acdc.f": Wording(
        title="What you answered doesn't fit the schema you named, so nothing was issued.",
        detail="The credential built from your answers fails against the schema {said}: {cause}.",
        hint="A schema is the issuer's own promise about what a credential of this kind says, so "
             "this is checked before anything is written down. `schema {said}` shows what it "
             "asks for; run the command again and answer what it declares.",
    ),

    # --- backups: one encrypted file, and the secret that opens it ---

    "e.input.range.secret.f": Wording(
        title="That secret is too short to protect a backup, so I won't make one with it.",
        detail="A secret needs at least {floor} characters and yours has {length}.",
        hint="Run `backup <path> --secret` again with a longer one, or leave `--secret` off and "
             "the backup is protected by this lockbox's own passcode instead.",
    ),
    "e.id.invalid.secret.f": Wording(
        title="That secret doesn't open this backup.",
        hint="I won't tell you whether it was wrong, empty or too short, because that would tell "
             "somebody guessing which half of the guess to keep. Unless whoever made the backup "
             "chose otherwise, the secret is the passcode of the lockbox it came from. Run "
             "`restore <archive> <path>` again to try another.",
    ),
    "e.state.conflict.archive.f": Wording(
        title="Something is already at that path, so I wrote no backup.",
        detail="{path} is already there, and what is in it may be the only copy of somebody's "
               "keys.",
        hint="Run `backup` again naming a path that is free, or add --force to write over that "
             "one deliberately.",
    ),
    "e.input.format.archive.f": Wording(
        title="That file is not a backup I can read, so I restored nothing.",
        detail="I could not read it: {cause}.",
        hint="A file that only half arrived, a file that was never a backup, and a backup that "
             "has been altered since it was made all look like this. Check you have the whole "
             "file and that it is the one you meant.",
    ),
    "e.input.format.archive.foreign.f": Wording(
        title="That is a zip file, and it isn't a backup heti made.",
        detail="It opened, and it is not one of mine: {cause}.",
        hint="Every backup heti writes says so inside itself, and this one doesn't. Check the "
             "path names the file `backup` wrote rather than some other zip.",
    ),
    "e.feature.unsupported.archive.f": Wording(
        title="That backup is in a format this heti doesn't restore, and I won't guess at it.",
        detail="It says it is a backup of version {version}, and this heti restores version "
               "{supported}.",
        hint="A backup written by a newer heti needs that heti to read it. Nothing here was "
             "touched, so the file is exactly as you found it.",
    ),

    # --- the delegation ceremony, which neither party can finish alone ---

    "e.state.conflict.not-delegated.f": Wording(
        title="That identifier has no delegator, so there is nothing for anybody to approve.",
        detail="{aid} was created without a delegator. Which identifier delegates another is "
               "settled at the moment it is created, and can never be added later.",
        hint="It can already act on its own. If you meant it to be delegated, create another "
             "with `mint --delegator <alias>`.",
    ),
    "e.state.pending.approval.r": Wording(
        title="That identifier's delegator hasn't approved its latest key event yet, so it "
              "cannot act.",
        detail="{aid} is delegated by {delegator}, and that party has not put its approval on "
               "record. Until it does, nothing {aid} signs can be verified by anybody.",
        hint="The next move is your delegator's rather than another try at this one. Run "
             "`delegation request <alias> <file>`, send that file to them, and finish with "
             "`delegation accept <alias> <file>` when they send one back.",
    ),
    "e.state.conflict.delegation-forbidden.f": Wording(
        title="Your delegator forbids delegation, so its approval doesn't count.",
        detail="{delegator} was created with the DND trait, which means nobody else will accept "
               "anything it delegates. {aid} would look approved here and nowhere else.",
        hint="That trait is settled when {delegator} is created and cannot change. Create your "
             "identifier again naming a delegator that allows delegation.",
    ),
    "e.state.conflict.delegator.f": Wording(
        title="That request asks a different identifier to approve it, so the one you are "
              "acting as will not.",
        detail="The request names {named} as its delegator, and you are acting as {aid}. "
               "Approving it anyway would write a claim into your own key history that you "
               "could never take back.",
        hint="If {named} is yours, `use {named}` and try again. Otherwise the other party has "
             "to create their identifier again naming the right delegator, because which one "
             "delegates them is settled when it is created.",
    ),
    "e.input.format.request.f": Wording(
        title="That file isn't a request I can approve, so I've written nothing.",
        detail="I found nothing in it waiting for a delegator's approval ({cause}).",
        hint="The file you want is the one the other party's `delegation request` wrote. Ask "
             "them to send that file again, exactly as it was written.",
    ),
    "e.state.conflict.witness-change.f": Wording(
        title="That request replaces too many of the other party's witnesses at once for me "
              "to approve it.",
        detail="It changes {changed} of {aid}'s witnesses, and {aid} previously required "
               "{toad} of them to agree — so approving it would let whoever signed it swap "
               "out the very witnesses that were protecting it.",
        hint="This is the attack that approving a delegation exists to catch, and I cannot "
             "tell it apart from an honest move. Ask them to change fewer than {toad} "
             "witnesses at a time, and to send a fresh request for each step.",
    ),
    "e.state.conflict.trait.f": Wording(
        title="The identifier you are acting as can only ever record key changes, so it can't "
              "record this.",
        detail="{aid} was created with the {trait} setting, which lets nothing but key changes "
               "into its key history — and approving somebody's request has to write an entry "
               "of another kind.",
        hint="That was settled when it was created and can never be undone. Act as one of your "
             "other identifiers with `use <alias>`, if one of them can approve instead.",
    ),
}
"""Every library code a typed command can reach, in the words the interface uses.

Keyed by the code string rather than by the :class:`~heti.errors.ErrorCode` object, because a
catalog is data: this dict can be written out, translated and read back, and an import of the
library's registry is not needed to do it.

Each entry preserves what the library refused and why. A register change is not a softening —
where the library says a lockbox holds no facet like that, this says it knows no identifier by
that name, and both are the same refusal to the reader each is written for. What does change is
the remedy: a hint that names a Python call is useless to somebody at a prompt, so every hint
here names a command.
"""


def reword(error) -> tuple[str, str | None, str | None]:
    """This error's title, detail and hint as a person should read them.

    The library's own three, unchanged, for a code this table does not carry. Neither the code
    nor its retryability is ever this layer's to restate: both come from the code itself, which
    is why they are not returned here.
    """
    # The named values, recovered by hand: ``ErrorCode.args`` names them in declaration order
    # and ``BakoboError.code_args`` carries them positionally in that same order, already capped
    # for echoing. bakobo/errors tick 23lm records this zip as the awkward part and asks its
    # first consumer to do it here rather than grow a helper upstream on one example.
    #
    # They are made safe here because this is where they are filled in. An arg is the one part
    # of a refusal that somebody outside wrote — a path, an alias, an address, a library's own
    # report of what a stranger served — and a refusal is a screen like any other, so what
    # reaches it is text and never an instruction to the terminal (:mod:`heti.tui.safe`).
    values = {name: safe(value) for name, value in zip(error.entry.args, error.code_args)}
    entry = REGISTER.get(error.code)
    if entry is None:
        # The library's own sentence, re-rendered from the same template it used, over the
        # values made safe. Its already-rendered ``detail`` carries the raw ones.
        return error.title, (error.entry.detail or error.entry.title).format(**values), error.hint
    return (
        entry.title,
        (entry.detail or entry.title).format(**values),
        entry.hint.format(**values),
    )
