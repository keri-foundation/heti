> This is a working paper from heti's development, kept for its history. It is not maintained, it may describe things that have since changed, and it cites the project's internal records freely. The current documentation starts at the [README](../../README.md).

# The heti TUI — design

**Status:** derived, current as of 2026-08-16. Decisions marked *adjudicated* were made by
Daniel in the 2026-08-15 and 2026-08-16 interviews, and every one of them is now recorded in
`this.i` — each node committed before the code it justifies. This document is derived from
that tree and yields to it wherever they disagree; `git log -- this.i` is the authority.

## 1. What this is

An interactive surface over the heti library: a stateful, flow-mode REPL a person uses to
create AIDs (including delegated ones), manage keys, keep contacts, and live the
credential life — issue, admit, spurn, present, revoke — against a lockbox. The lockbox is
storage and never an interface (glossary: *lockbox*); this TUI is the interface. It ships
inside the heti repo and distribution so that everything it needs from the library lands as
library surface first — agent frameworks drive the same APIs headlessly, with no TUI import.

Command name: **`heti`** (*adjudicated*). Shape: **flow-mode REPL** — prompt_toolkit for the
input line (history, completion, editing), rich for rendering — never an alternate-screen
app (*adjudicated*). Grounds: terminal-native selection/copy is a requirement; scrollback is
the audit trail; utina's print doctrine ports directly.

## 2. Where it lives

`src/heti/tui/` inside the existing package, behind an optional dependency extra:
the `tui` extra pulls `prompt_toolkit` and `rich`; the base install stays
library-only, so embedders never carry UI dependencies. The `heti` console
script is registered unconditionally and imports `heti.tui` lazily; if the extras are
missing it fails closed with one complete sentence naming the install command.

The TUI imports produce/consume surfaces; nothing under `heti.anchored` or `heti.ephemeral`
may import anything under `heti.tui` or `heti.coia` (display is downstream of evidence,
never upstream — enforced by AST quarantine tests, the utina `@cldspl` pattern).

## 3. Session model

The REPL holds the open lockbox, its recovery code when supplied during this sitting, and the
active facet, all UI-layer state. The code is cleared when the lockbox closes or another opens.
`open` asks only for the passcode; the first mint, rotation or abandonment asks once for a
recovery code if this sitting does not hold it, then reuses it for later acts (`@7eg285mu`).

- **The open lockbox** — one at a time, opened by passcode at startup or via `open <path>`.
- **The active facet** — the capacity in which acts are performed. heti must never default
  facet selection (`this.i` @3v6pr7st); the TUI *may*, because the user set it. Every
  act-performing command echoes the acting facet's alias in its output, so the capacity in
  play is always on screen. `use <alias>` switches; an act with no active facet **refuses**
  rather than guessing or prompting, because a prompt at that moment would be asking a person
  to pick a capacity while they are thinking about something else. Reads that name an
  identifier take it as an argument (`kel`, `status`); reads whose subject is retained
  *within* a capacity use the active one (`credentials`, `credential`, `forget`), since a
  lookup ranging over identifiers would itself be the cross-facet correlation retention is
  forbidden to perform.

A session also **carries one composition-root argument**, which is not another piece of mutable
session state: where this machine keeps heti's own configuration, the file that names a standing witness
set (`this.i` @7trt3us8). It is on the session because `create` is the one command that reads it
and a command receives nothing but a line and a session. Its default is `None`, meaning *there is
no application configuration* rather than *look in the usual place*, and that default is
load-bearing: `heti demo` runs `create` three times and builds its own sessions, so a default that
went looking would make the golden transcript depend on whoever ran it — regolding cleanly on a
machine that has a config and failing in CI, which has none. `repl.loop` is the only place a real
path is filled in.

A session may also **hold a resource whose lifetime is the sitting**, which is a different
thing from that user-visible state. Since 2026-08-22 there is one: the
throwaway witness `temp-witness` stands up (`this.i` @0xdmh6tv). No screen reads it except the
one about the witness itself, and it is held on the session because the session is the only
thing in the interface whose life matches the promise the command makes — that these witnesses
die when this sitting does.

That promise is kept by binding the witness to the **process** (`atexit`) rather than to the
REPL loop's own teardown. The loop's `finally` closes the lockbox and would be the tidier
place, but it is one of three ways a sitting can end — a piped script and an embedder driving
`run_line` are the others, and they share no teardown — so the wider binding is the one that
cannot be missed. A witness that outlived the process would be the failure this is written
against; a session that never reached a teardown of its own is not a case it has to survive.

**The witness runs on a thread of its own, and that is forced.** `commands._finish` bridges to
the library's async verbs with `asyncio.run` on the calling thread, so a loop lasts exactly as
long as one typed line and a pool made inside a command dies with it. The demo inverts this by
owning the loop for the length of the run and pushing each act onto a thread; a session cannot,
because the person owns the foreground. So the session keeps the foreground and the witness
gets a loop nothing else drives — two schedulers, which is the shape the real world has anyway.
One consequence is worth writing down: keripy announces each witness with `print`, and the pool
keeps that off the screen with `redirect_stdout`, which swaps `sys.stdout` for *every* thread.
`console.py`'s open prompt is `input(prompt)`, which resolves `sys.stdout` when it is called, so
the sink the pool writes into routes by thread (`heti.tui.throwaway._Chatter`): the witness's
own thread is buffered, and everything else passes through to the screen. Without that, a
ceremony prompt written inside one of those windows would vanish and a person would sit at a
question nothing had shown them — which happened to the demo's hold prompt on 2026-08-22.

Exit statuses and error posture follow the Bakobo error standard: every failure renders a
stable symbolic code, complete sentences, and an explicit retryability line. heti's own
refusals (`AMBIGUOUS_ALIAS`, `OOBI_UNANSWERED`, `ACDC_REVOKED`, …) keep their codes, and the
TUI adds codes only for obstacles that are new at its layer.

**The code is the join; the prose is the TUI's** (*adjudicated* 2026-08-16). A library error
speaks to developers and may use the theory register; a screen speaks to a person and must
use the user register. So the TUI carries a rewording table keyed by symbolic code: a code
it has prose for renders that prose, and any other code passes through with the library's
own text. This is the general shape rather than a heti quirk — the stable code is what makes
rewording possible at all, and it is the same seam localization would use, so the table is
structured to be translatable (one entry per code: title, detail, hint) rather than as
inline string edits. A code with no entry is never a failure: it degrades to the library
sentence, which is always complete and correct if not always person-facing. Coverage of the
person-reachable codes is a test, so a new refusal reaching a screen untranslated is caught.

## 4. Display doctrine

*Adjudicated:* the TUI assumes **corpus posture** — recognition channels on. Rationale
recorded in `.ignored/tui-research-2026-08-15.md` §5: in a lockbox-backed TUI the eye
locates and recognizes among entries the store binds byte-exactly; the machine judges
equality. Three standing conditions keep that sound:

1. No screen ever invites an equality judgment on recognition cues — no side-by-side
   teaser comparison affordance exists anywhere.
2. The ceremony that clears the unverified flag (`,0` — COIA v2 puts the flags after a
   comma) is a full-value comparison over an out-of-band channel, never a glance at cues.
   `OtherFacet.confirm()` is the only writer and only a human drives it — either through the
   `confirm` ceremony, or by answering the provenance question at the moment the entry is
   made, which is the same decision taken at the moment the evidence is freshest (`@7zqsgz78`).
3. Recognition cues are cell-aligned and domain-separated per the entviz spec, so shown
   characters always match what a full rendering would show.

The rendering stack, in order of authority:

- **Alias first.** A party is named by its COIA alias (`heti.coia`), never by a truncated
  identifier; a prefix shown beside an alias is rejected by name (utina @clcoia). An
  un-aliased or unknown identifier renders as itself, in full — inventing a name is a worse
  lie than showing the bytes.
- **heti composes the alias, and maintains the flags on it** (*decided* 2026-08-25, `this.i`
  @8t5uez4y). It stores *who* an identifier is for, in what *role*, in what *scope*, and
  renders the name from them, because none of the guidance below is possible over a string
  somebody typed: reflexivity would have to be guessed by inspecting it, which COIA's own
  registry rules out, and a rename would be uninterpretable, so no honest re-set policy for
  the unverified flag could exist. **A partless alias remains and is never refused** — every
  alias predating this is one, parts cannot be recovered by parsing, and a person who wants
  their own label keeps it. heti reads flags off such a label where the person put them there
  and never adds one.
- **Five flags are maintained and three are the person's** (`@9nk9w47r`). Unverified follows
  the confirmed decision; test, retired and compromised are written the moment heti observes
  the grounds — a mint marked `--test`, an abandonment, a duplicity finding — and none of the
  three is ever taken off again. Pairwise, second-hand and do-not-use are exactly what heti
  cannot observe, so `flags <alias> --set` is where a person records one.
- **The test flag has a second seam, and it is about somebody else's identifier** (`@0uq4v4fg`).
  A witness can declare that it is laboratory infrastructure, in a signed `/decl/tags` reply
  that rides the OOBI rails heti already resolves, and an identifier inherits that from any
  witness in its set. So `mint` writes the digit when a designated witness says so, and
  `resolve` and `refresh` write it on a **contact** whose witness set does — which is the part
  worth having, because heti had no way to tell a person that somebody else's identifier was a
  test one. The union is monotone: one declaring witness is enough, no quorum of silent ones
  excuses it, and there is deliberately no `production` tag to claim, so silence means "nothing
  claimed" and must never be rendered as assurance. What a lockbox has once seen a witness
  declare it never unsees — BADA keeps only the latest reply, so without a memory of its own a
  laboratory witness could launder every identifier minted against it by re-declaring
  (`@39j9vrt2`).
- **A flag may change what a screen says and never what heti does** (`@77q4tzd9`). This is the
  bound on the whole design and the line it runs closest to: the day a digit decides an
  outcome is the day a nickname has become an input to evidence, which the AST quarantine
  above exists to make structurally impossible. What heti volunteers instead is three levels —
  `flags` on demand, a count on the way into a lockbox, and a note at an act that touches a
  flagged entry.
- **The pill second.** A one-line rendering supplied by entviz-py, designed at
  `[private reference]` (authoritative; build in flight): a four-glyph
  color-bar prefix, then the value's own cells in their own colors, with separators that
  summarize the cells they hide. No type word, no hue chip, no band letters. Colour has two
  rungs, `256` and `none` — truecolor is not supported — and the printable width is a
  property of the value that the host reads rather than sets. The module first exists in
  0.18.1 (it is absent from 0.18.0), and the floor is now `entviz>=0.18.3`, where the
  uncolored rung began substituting glyphs rather than stripping escapes — both moves are
  correctness constraints rather than preferences, because the screens assert against the
  substituting rung (`this.i` @j8j0tlw0). heti
  reaches it through one module, `heti.tui.pill`, and reaches it *lazily* — a base install
  carries no entviz, and `heti --help` must still answer, so the import happens inside a
  function and its absence becomes a refusal rather than a traceback.
- **The pill sits second, and that is now load-bearing.** Alias first, pill second, other
  columns after — because a column is padded to the widest cell it holds, and a pill in the
  last column would make `Pill.width` decorative. Listings measure with `Pill.width`, never
  `len`, and never assume one width across value types.
- **Full value on demand.** `whois <alias|prefix>` prints the untruncated identifier,
  unwrapped, so terminal selection captures it — the single expand affordance. The pill
  design supplies a form for exactly this, the *whois line*, which opens with the same
  four-glyph prefix as the pill so the two tie together by eye, then a space, then every
  cell of the value. That line is the whole of it: **the value is shown once**
  (*decided* 2026-08-22, `this.i` @52lcyt3r, superseding the two-line form adjudicated
  2026-08-16). A second, bare copy was carried for a while on the argument that a
  whole-line drag catches the glyph prefix; nobody copies that way — a double-click or a
  drag across the text is what people use, and the space stops both at the value — and the
  base64url word-boundary hazard the same argument named (`-` and `_`, which terminals
  disagree about) hits a bare line exactly as hard, so the extra row never fixed it.
- **Colour discloses nothing the text withholds.** A cell's 24-bit token and its colour are
  the same number in two notations, and quantizing to 256 loses information rather than
  adding it — so cells are shown whole or not at all. The prefix and separators are
  fingerprint-derived and *do* summarize elided cells; that is deliberate, lossy, and
  acceptable only because the pill is a recognition surface and never a verification one.
- **Color never carries meaning alone** (every semantic is a word first); pad before paint;
  `NO_COLOR` beats `FORCE_COLOR` beats `isatty`; no `--color` flag. The two renderings are held
  to *rung parity*, not to escape-stripping: the uncolored screen carries no escapes at all,
  both rungs print the same width, and they agree at every position outside a pill. Inside a
  pill they may differ, because entviz's uncolored rung **substitutes** braille carrying what
  colour would otherwise have said rather than dropping escapes (*decided* 2026-08-22,
  `this.i` @j8j0tlw0, superseding "stripping ANSI yields the uncolored screen exactly" — a
  property that had been true and was never promised). `assert_plain_parity` in
  `tests/tui/conftest.py` asserts that form over every golden screen, and each screen's
  uncolored expectation is built with entviz's own `color="none"` rendering.
- Aliases are attacker-influenced text when suggested by counterparties: normalize before
  echo, never render control characters, length-capped.

## 5. Command surface (v1)

**Two vocabularies, never mixed** (*adjudicated* 2026-08-16). The UI speaks the user
register: **identifier** (the user-friendly word for an AID; a user has one per facet, but
the UI never says "facet" or "AID"), **contact** (an identifier for which OOBI resolution
has occurred — another party's by construction, since resolving is how the entry comes to
exist; one's own once it has resolvable OOBIs), and **alias**. The theory register — facet,
AID — belongs to the API, the intent tree, and this document's architecture prose, and
never appears in UI text.

Nouns and verbs, resolved by prefix, aliases matched with query normalization
(`coia.normalize_query`). The mapping to Daniel's feature list:

| Feature | Commands |
|---|---|
| 1. list AIDs/aliases | `identifiers` — the user's own identifiers |
| 2. OOBIs / contacts | `resolve <url> [--alias … \| --who … --role … --scope …] [--trusted]`, `contacts` — every identifier whose OOBI resolution has occurred, one's own included and marked; `refresh <alias>`, `confirm <alias>` (ceremony); `remember <identifier> <alias>` — the other door in, for an identifier that carries its own key and therefore has nothing to resolve (`@93zcwvcs`). It is what makes a witness nameable to `mint --witness` and `rotate --add`, and it is general rather than witness-shaped: a person's own throwaway identifier reaches an alias the same way. An identifier whose keys can move is refused, because its key state is exactly what a bare value cannot carry |
| 3. search | `find <text>` — normalized, over aliases, identifier prefixes, and schemas by SAID prefix or title; a kind column keeps the mixed table legible, since a value on the clipboard does not say what it names. Ambiguity lists, never guesses |
| 4. KEL | `kel <alias>` (event-by-event; needs the core read API), `status <alias>` |
| 5. credentials by role | `credentials [--held|--issued]`, `credential <said>`, `forget <said>`. Held and issued are the roles retention keeps; spurned and merely-presented are deferred by intent (`368skmjs`), and revoked is not a role but a standing, re-checked when you ask |
| 6. schemas | `schemas [--known|--partial]`, `schema <said>`, `learn <file|oobi>` |
| 7. issue | `issue <schema>` — wizard reads the JSON Schema, prompts fields, completes AIDs from contacts. Each credential is issued in a registry of its own, made by the issuing, so there is no registry to create or choose (`@7dcltme4`); `registries` lists them, one per credential issued |
| 8. admit | `admit <grant-file>` / `spurn <grant-file>` (transport stays caller-owned: files/paste) |
| 9. revoke | `revoke <said>` — the registry is found through the issuer's own copy of the credential, so a forgotten credential cannot be revoked from here |
| 10. secrets | `secret set|get|ls|rm` (needs the core tier) |
| 11. backup | `backup <archive> [--secret] [--force]` / `restore <archive> <path>` — one AES-256 zip; the archive does not contain the recovery code, and it is kept apart from that code. Restore reports which addresses may have gone stale and names the command that refreshes each; the restored lockbox needs the code to mint, rotate or abandon |
| — | `create <path>` shows a newly generated recovery code once, asks the person to type it back, and keeps it for this sitting. `recovery` gives a legacy lockbox its first code, with the same confirmation, and explains that each existing identifier remains not split until its next rotation. Both refuse to replace an existing code (`@7eg285mu`) |
| — | `mint [--witness … --toad … --no-witnesses] [--delegator …]`, `approve <request-file>`, `accept <approval-file>`, `rotate`, `abandon`, `rename`, `use`, `grant <said> --to <alias>`, `publish` — mint, rotate and abandon need the recovery code; if this sitting does not hold it, the screen asks for it once. Identifier listings and `whois` name an identifier that is not yet split and tell the person to rotate it once |
| 14. a standing witness set | An application config at `~/.config/heti/config.toml` (XDG), TOML, read with stdlib `tomllib` and **never written**. `create` copies it into the new lockbox and says on screen that it took a copy; from then on **the lockbox's own copy is the only thing consulted** — no runtime precedence, no fallback, and an edit to the application file changes what the *next* lockbox starts with rather than what an existing one mints under (`@7trt3us8`). `mint` defaults from that copy: `--witness` names a set outright and wins, `--no-witnesses` designates none on purpose, and silence takes the standing set — or, in a lockbox that has no copy, designates nobody exactly as before. Witnesses are listed by **address**, and resolution is lazy at `mint`, so `create` stays offline. The set carries its `toad`, because a set without a threshold is not a default anybody could use; `--toad` overrides per command. A backup carries the copy, so a restored lockbox mints under the set it was created with. heti the library never learns any of this exists (`@0wrjurj0`), which `tests/test_config_quarantine.py` enforces structurally |
| — | `temp-witness` — stand a real keripy witness up inside this session, for somebody who has none to point at (`@0xdmh6tv`). `mint` refuses a designated witness with no known endpoint, so without one a first identifier cannot exist at all. It is **not a deployment** and the screen says so on every printing: the witness dies when the session does, and designating it is permanent, so anything minted against it is bound for good to something that will not exist tomorrow. Typing it twice hands back the one already serving |
| — | `flags [<alias>] [--set <n>\|--clear <n>]` — what the digits on a name mean, what would clear each one, and the three the person may change; bare, every entry carrying something with whose move it is (`@77q4tzd9`). A lockbox carries a copy of the language it composes aliases in, and of what it asks of an identifier's construction, in the same `config.toml` the standing witness set uses — `[alias] language`, and `[fitness] min_witnesses` (`@8t5uez4y`, `@4dyjv053`). Whether a witness count and a threshold admit duplicity detection is **not** a knob: that is arithmetic KERI fixes, computed by keripy's `ample`, and heti checks it whatever any file says |
| 12. what waits | `pending` — everything in flight, grouped by whose move it is (`@3k0l2kdk`). The REPL says the count on the way into a lockbox, because a queue nobody looks at is the `kli` failure this replaces; silent when empty |
| 13. multisig | `multisig propose <alias> <file> [--member … --threshold … --next-threshold … --witness … --toad … --delegator …]`, `multisig review <file>`, `multisig join <in-file> <out-file>`, `multisig assemble <alias> <in-file> <signature-file>…`. Four verbs, no lead among them, and no resume verb: assembling again with whatever signatures are in hand *is* resuming (`@7eqlgph8`) |
| — | `multisig rotate <alias> <file> [--member … --departing … --threshold … --next-threshold … --cut … --add … --toad …]`, `multisig issue <schema> <file> [--to …]` (the credential's own registry incepted and blinded in the one anchor the members sign, its salt sealed to every member's keys, so there is no registry ceremony before it — `@8phxpyt7`), `multisig revoke <said> <file>`, `multisig grant <said> --to <alias> <file>` (assembled with `--out <file>`, the one act whose product leaves the lockbox). The four verbs above serve **every** kind, because the library's do — a person hands `review` a file without knowing what is in it — so only the proposing half grows a command per act. Each takes what its single-signer counterpart takes plus the file, file last: `rotate` names its target because `rotate <alias>` does, and the other three act as the identifier `use` chose because their single-signer forms do |

**The UI says multisig** (*adjudicated* 2026-08-17, `@2u7yextt`), directly, and a person is expected to learn the term. Not "jointly controlled", not "shared" — joint issuance is likely the better model long-term, with multisig becoming a specialized mode of it, so a plain-English euphemism would misdescribe the specialized thing once the general one exists. This overrides `@7eqlgph8`'s own wording, which said such an identifier appears among one's own *marked jointly controlled*. Since 2026-10-05 (`@6z382ntl`) a multisig does not appear among one's own identifiers at all: it is a **contact**, listed under `contacts`, marked as a multisig with its member count and whether one of this lockbox's identifiers takes part or took part. A lockbox that never took part lists it as an ordinary contact, because a key history does not say whether an identifier with several keys is a multisig. What is one's own is the identifier taking part. `use <multisig>` still means acting for it — the act is the group's, made of members' contributions — and resolves the one current membership in this lockbox, refusing by name when there is none or more than one.

Deferred out of v1 (*adjudicated*), each carried as a tick: IPEX negotiation (apply/offer/agree — heti refuses them by name), edge-chained ACDCs, challenge/response contact authentication (the confirm ceremony keeps a slot for it), an ecosystem bootstrap profile beyond a minimal `init --profile <file>` (iurls/durls-style). Multisig identifiers were on that list until 2026-08-17 and are now built: the four verbs above, over the library's `propose_group`/`review_group`/`join_group`/`assemble_group`, and since 2026-08-18 over every act a group can perform — rotation and departure, issuance and revocation. (A separate registry-inception act existed until the public registry model was retired, `@7dcltme4`: a joint issuance now incepts its credential's registry itself.) Since 2026-08-20 a group can also **hand a credential out**: `multisig grant` is the fifth rite, and the only one whose product is an artifact for somebody *outside* — so `multisig assemble` grows an `--out <file>` there, refused by name for the four kinds that land in this lockbox (`7hdrt8ng`, closing ticks `2qbd` and `46gf`). What is *not* built is abandoning a multisig identifier (tick `754j`), and closing the narrower residue `2qbd` leaves: a single call to `Membership.sign` (formerly `GroupFacet.sign`) returns a partial signature whose type does not say so. Signing as a group works — `G17` has both members sign one payload and a keystore-free consumer accept the pair.

## 6. Library growth this forces (the interleaved verticals)

Each vertical lands core API + TUI screen together; the screen is the oracle that proves the
API; an agent framework consumes the core half only.

- **V1** AIDs/contacts: KEL event-listing read API (today only CESR bytes + `KeyState`).
- **V2** schemas — *built*. A schema is known (bytes held) or pointed at (an address on
  record, unfetched); resolution is the only road between them (`7xfg5kqq`, `641b12c`).
- **V3** credential retention — *built*, closing tick `442f`. Evidence is kept and a verdict
  never is; held and issued only (`368skmjs`). A credential a *group* issues is kept under the
  **group's** identifier inside each member's own lockbox, since there is no group lockbox and a
  member's own listing is what facet isolation keeps separate (`8qjtuw68`, closing tick `24mh`).
- **V4** arbitrary secrets — **deferred by Daniel, 2026-08-16.** Not an oversight: no named
  consumer needs them, and a password manager may be a different product. The nearest real
  need is issuer-side blinding-salt custody, which tick `7vhf` already holds.
- **V5** backup and restore — one encrypted archive, and a restore that says what it could
  not carry (`0sp4ygs0`).
- **V6** what waits, and the multisig ceremony — *built*. The queue is a read model over the
  escrows keripy already keeps, so it needs no transport and no background loop and never
  touches a courier (`3k0l2kdk`); the ceremony circulates a configuration, returns a signature
  and assembles locally (`7eqlgph8`, `8se38kck`, `0zv3wt9w`), and `review` reports drift where
  `join` and `assemble` refuse it (`9m5urzxh`). The screen the vertical exists to prove is
  `multisig review`: it is the surface a person consents on, so it names every member as this
  lockbox knows them, the weight bound to each, and whether their keys have moved — with
  "cannot tell" said honestly rather than rendered as "no".

  **The rotation screen is the one where control changes hands, and tick `7qgq` binds every
  word of it.** It shows the roster change — who joins, who stays, who is leaving — and per
  leaver whether they have signed *this copy*, which is a fact about the bytes in hand and
  never about the world: a leaver who has not signed this copy is reported as not having
  signed it, never as refusing, because heti has no way to learn a refusal at all. The
  reader's own position leads the screen rather than sitting in a table, since somebody
  signing away their own place should never do it by accident. And **nothing anywhere may
  render "departed", "left", "resigned", "agreed" or "consented" over a gathered KEL** — a
  finished departure is byte-identical to an ejection there, so all any screen can say is that
  a member was removed. `tests/tui/conftest.py` sweeps every console the suite renders for
  those words, so a screen added later inherits the rule.

## 7. Testing

Strict TDD, 100% branch coverage of new code, per AGENTS.md. The utina seams port directly:
an injected `Console` (out/err streams, color flag, input feed) makes every screen a pure
function of (command, lockbox state); golden screens are held to the rung parity of §4 rather
than to ANSI-stripping; AST quarantine tests for the import boundaries; the entry-point oracle
includes an install-and-invoke smoke (`heti --help` from a fresh venv), not just pytest.
Live-witness flows reuse the `tests/produce` harness (publishing it via `heti.testing` is
tick `2rpm`, and this TUI is the "first real consumer" that tick `3izs` gates on).

## 8. Later pressures, recorded not built

- **Divided posture** (signify/keria-style: encrypted lockbox on a server, keys used only at
  the edge): no `this.i` node exists; nearest doctrine is @2hsp3m/@lg5q7y (the edge always
  verifies). The pressure it puts on v1 is only this: keep every TUI capability a thin call
  over library surface, so a future remote-lockbox client substitutes at the library seam,
  and treat the on-disk LMDB layout as an implementation detail no TUI feature may depend
  on. An export format question rides with V5 backup.
- **Terminal entviz pill** — *landed 2026-08-16*, `entviz>=0.18.3`, designed at
  `[private reference]`. Not a later pressure any more; see §4.
