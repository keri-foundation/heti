> This is a working paper from heti's development, kept for its history. It is not maintained, it may describe things that have since changed, and it cites the project's internal records freely. The current documentation starts at the [README](../../README.md).

# ACDCs, v2-first — the tranche plan

> **Superseded in part (2026-10-14).** heti no longer issues or accepts `upd`, and there is no person-created registry: every credential gets a registry of its own with blinded state, ingested through keripy's issuer engine (`this.i` @7dcltme4, @7xcwp495, @52nmpc23, @8phxpyt7). The rows below that name `upd`, `create_registry` or `Registry.issue`/`revoke` record the tranche as it was built, not heti as it is.

*Approved 2026-08-14. Rev 1 was reviewed by the keri-review-panel
(`reviews/2026-08-14-acdc-plan/`, 23 findings, 3 blockers, 1 refuted); this revision dispositions
every finding — the three blockers and most mediums as revisions below, one fork (registry form)
decided by Daniel: **unblinded first**. This document is the tranche's shape and the research
behind it; it is **not** a `this.i` decision — each consequential choice below still gets its own
node and its own commit before the code it justifies (`dev/methodology.md`). The per-group test
catalogue lands separately as `docs/acdc-tdd.md`, matching `docs/produce-tdd.md`.*

*Ticks opened from this document: `72fi` (the keripy sync, T0), `5s42` (the v2 registry verifier,
T2), `2ett` (produce half, T3), `4a22` (IPEX choreography, T5), `2esz` (edge verification,
deferred), `7vhf` (blindable production, deferred), `3fyx` (IPEX negotiation verbs, deferred),
`4qij` (SMT-anchored registries, refused), `3qtb` (GCD on the real schema, survives closure),
`4aik` (the heti-side cross-reference to the upstream defect record), and `25ra` in `bakobo/schema`
(the GCD's v2 revision). In `upstream-ledger`, the upstream-facing record: `3nch` (spec editorial batch),
`3b5o`, `57ud`, `5qcy`, `7skf`, `5u4y` (spec issues), `5lnt`, `55ms`, `6rf2`, `32r7`, `4d3i`,
`77mz` (keripy issues/PRs). Ticks this tranche closes: `2lpy`, `3bz4`, `5hmx`.*

## 1. Recommendation

ACDCs are the right next tranche, and the right shape is **v2-first**. Three ticks have been waiting
on this slice by name (`2lpy` seal-anchored verification, `3bz4` verify-the-anchor-yourself, `5hmx`
the recency API), the produce tranche explicitly deferred credential issuance to "its own tranche
and its own plan" (`produce-tdd.md:287`), and the GCD — the first real consumer, imbu's authority
evidence — is an ACDC.

v2-first because v1 would be a deliberate step backward on three measured facts. heti's facets
already mint KERI v2 KELs (`mint` passes no version; the fork's `Habery` default is `Vrsn_2_0`,
`keri/app/habbing.py:899`), and keripy's v1 credential stack actively fights a v2 hab —
`Registry.make` defaults its version from the hab and raises on a v2 one unless `Vrsn_1_0` is forced
at every call site (`keri/vdr/credentialing.py:315`). The v1 stack also carries landmines heti would
have to code around rather than fix: its credential `Verifier` never re-runs `Tever.verifyAnchor`
(the three call sites are all TEL-ingest: `keri/vdr/eventing.py:1045`, `:1117`, `:1275`), never
checks the ACDC's issuer field against the registry's controlling AID, and saves a directly-presented
revoked credential exactly like a live one (`keri/vdr/verifying.py:142-145`, the raise commented
out). Each of those is now also recorded upstream-facing (upstream-ledger `55ms`, `6rf2`, `32r7`). And v1
wire artifacts, once issued, persist.

The cost, stated plainly: **nobody has written a v2 registry verifier yet — not upstream, not
anywhere.** Upstream main has the v2 event builders (`regcept`/`blindate`/`acdcmap`,
`keri/acdc/messaging.py`), the `Blinder` blind/unblind crypto (`keri/core/structing.py:1283`), the
registry database schemas (`RegBaser`, `keri/acdc/regbasing.py`, complete with missing-anchor and
out-of-order escrow slots), and v2 IPEX builders and handlers — but `registring.py`,
`registraring.py`, `registering.py`, `acdcing.py` and `containing.py` are docstring-only stubs, and
nothing in `src/` consumes a `rip`, `bup`, or `upd`. The stub docstrings name their intended
contents; `registring.py` is "Registry (TEL) event support" — the verifier's home. Bakobo writes it,
in keripy's idiom, in bakobo/keripy, shaped as an upstream PR that Daniel opens himself.

Two scope lines, stated so nobody re-litigates them later. **Until a second implementation can
verify a v2 registry, heti-issued credentials are intra-ecosystem evidence** — imbu can rely on
them because imbu embeds heti; no external party can verify them yet. The upstream PR is the
lifting condition, and the version boundary fails loud (a v1 verifier rejects the v2 version
string), so the limit is detectable, not silent. And **heti issues unblinded (`upd`) registries
this tranche** — Daniel's call, 2026-08-14, because the blinded form is still settling (its blind
derivation is unpinned upstream, upstream-ledger `3b5o`) and no present consumer needs hidden status. The
T2 verifier handles both forms regardless, because a registry it meets in the wild may use either
(spec `:1962`). Blindable *production* — salt custody, per-event blind disclosure, and the no-op
blind-rotation churn that actually delivers the format's privacy — is deferred as one package on
tick `7vhf`. The panel's privacy lens confirmed the churn is not optional dressing: without it,
observer-decorrelation and knowledge-decay do not hold, so claiming the format without scheduling
the churn would have been privacy theater. The v2 registry design and heti's facet isolation are
privacy-aligned in spirit, but they operate at different strata — per-facet AIDs resist deployment
correlation, blinded TELs resist observer state-reading — and this plan claims only what the
tranche builds.

## 2. Open ticks — one precondition, three closures

| tick | relation to this tranche |
|---|---|
| `72fi` | **is** T0 — the sync is a precondition because the pin is 62 commits behind the upstream merge-base and the v2 IPEX/example work landed upstream since |
| `2lpy` seal-anchored verification | **closed by** T2 + T4. The operation `@vky5rj` deferred here — verify data sealed in a KEL, deriving the key-state position from the seal — is the registry verifier's core loop |
| `3bz4` | **closed by** T4 — heti (and the T2 verifier) confirm every anchor against the issuer's KEL on the presentation path; there is no ingest-ordering dependency to inherit because we are not inheriting keripy's v1 `Verifier` |
| `5hmx` | **closed by** T4 — `recency` becomes a required keyword on `verify_acdc`, with the semantics §7.1 settles |
| `2esz` | **opened**, and closed 2026-09-15 by `@7glgxqpp` when the real consumer arrived — an `E1E` edge is surfaced unwalked, everything else still refuses. Walking a chain remains open on `673b` |
| `7vhf` | **opened** — blindable-registry production deferred as one package: salt custody (core tier, issuer-side), the discloser handoff ceremony, and blind-rotation churn arrive together when a consumer needs hidden state |
| `3fyx` | **opened** — IPEX negotiation verbs (`apply`/`offer`/`agree`) deferred; this tranche ships `grant`→`admit` plus `spurn` |
| `4qij` | **opened** — Merkle-root/SMT-anchored registries refused by name; T2's seal acceptance set is the `{s,d}` couple and bare-digest seals |
| `3qtb` | **opened, survives closure** — the tranche may prove T6 on a test schema, but this tick stays open until a real GCD v2 has been issued and verified end to end |
| `4aik` | **restructured** — now the heti-side cross-reference to the per-defect upstream record in upstream-ledger (§7.6) |
| `25ra` (bakobo/schema) | **cross-repo** — the GCD schema is v1-shaped (`ri` field); its v2 revision happens in bakobo/schema |
| `7252` external-oracle KEL | independent — keria agent KELs are KERI-v1 KEL captures, unaffected by ACDC work |
| `3zoj`, `4onh`, `2rpm`, `3jny`, `6wup`, `22il`, `26e5`, `2y74`, `3izs` | independent |

## 3. What the spec requires

From `[private reference]`. **Provenance caveat:** the checkout is
on `fix-worked-examples-schema-1520` (HEAD `651df33`, "Sync Working ACDC Examples with the keripy
reference implementation"), not the upstream default `revised-format`; it is the branch whose worked
examples match keripy, which is why it is the right one to build against, but line numbers below are
that branch's. Spot-checked 2026-08-14 (`:1669`, `:1922`, `:2015`, `:2133`, `:2135` read directly);
the panel's re-anchoring pass then confirmed every citation live at `651df33`.

The subtleties that must not be got wrong:

- **Every registry event MUST be anchored.** "The SAID of this [`rip`] event MUST be anchored in the
  Issuer's KEL as the Registry proof seal. Update events in the Registry's TEL MUST also be
  anchored" (`:1669`). The seal's JSON shape is `{"s": <TEL event sn>, "d": <TEL event SAID>}`
  (`:1922`), though `:1918` also allows a seal "as simple as the event's SAID" — a tension now
  recorded upstream (upstream-ledger `3nch`). Note `seal.s` is the **TEL** event's sequence number — never
  conflate it with a KEL sn. **The spec's stated CESR code for the couple, `-T##` (`:1931`), is
  wrong**: the CESR spec (`:933-936`) and keripy's `CtrDex_2_0` assign `-S##` to seal source couples
  and `-T##` to triples. heti builds against `-S##` and the defect rides `3nch` — this is exactly
  the class of error the review's wire lens exists to catch before it froze into a `this.i` node.
- **TEL events are unsigned.** The KEL anchor is the sole authenticator; the signed commitment in
  the seal "is cryptographically equivalent to signing the transaction event itself" (`:1949`
  region). A verifier checking signatures on TEL events is checking something the spec does not
  define.
- **The anchoring KEL's controller MUST be the registry's issuer.** A seal in a KEL whose controller
  AID differs from the `rip`'s `i` field is "merely a nonrepudiable endorsement… not a
  duplicity-evident nonrepudiable commitment by the Issuer" (`:2015`).
- **The registry binds to the ACDC through two more equalities, and they are the issuer's only
  commitment to the credential.** v2 ACDCs are not directly signed; the Issuer Commitment Rule
  (`:1843`) is discharged through the anchored TEL, so the update event's transaction-ACDC SAID
  (`td`) **must equal the presented ACDC's `d`**, and when the ACDC carries `rd` it **must equal the
  `rip`'s `d`**. The panel's security lens showed (SEC-F1) that without these named checks a
  verifier passes every other obligation while accepting a revoked credential presented with a
  sibling registry's issued status. Both equalities are first-class T2/T4 obligations, with the
  substitution attack in the adversarial catalogue.
- **The registry model is three event types** — `rip` (inception, fields `[v,t,d,u,i,n,dt]`), `bup`
  (blindable update, `[v,t,d,rd,n,p,dt,b]`), `upd` (unblinded update, `[v,t,d,rd,n,p,dt,td,ts]`)
  (`:1985`, `:1989`, `:1993`). `n` is hex, zero-based; `p` is the prior event's `d`; `rd` is the
  `rip`'s `d`, which binds registry→issuer because `i` lives in the `rip`. A registry MAY mix `bup`
  and `upd` over its life (`:1962`). The spec is ambiguous between gap-permitting monotonicity
  (`:2023`) and strict increment (`:2135`) for `n` — heti pins `n = prior + 1` (§7.3, upstream
  record `57ud`).
- **The blinded attribute block** (verify-side only, this tranche) is a fixed-field CESR
  concatenation with virtual labels `[d, u, td, ts]` (`:2049-2060`); the BLID (`b`) is its SAID by
  the dummied-`d` fixed-field derivation (`:2141`), conformance vectors at `:2166-2170` and
  `:2209-2213`. The blind derives from a salt shared only between issuer and designated discloser,
  path = the TEL sn (`:2133`); the algorithm and tier are unpinned by the spec (upstream record
  `3b5o`), so keripy's `Blinder` is the de-facto standard heti verifies against. The holder
  discloses a per-event blind, never the salt.
- **ACDC v2 message shapes:** top-level order `[v,t,d,u,i,rd,s,a,A,e,r]`, required `[v,d,i,s]`
  (`:32`, `:36`); `rd` is **optional** and MAY be absent for correlation minimization (`:2019`), so
  registry discovery cannot assume the ACDC names its registry — §7.3 pins how `verify_acdc`
  discriminates and reports. The **most-compact-form SAID** algorithm (`:130-151`) is the
  verification bedrock: depth-first, leaf blocks SAIDed on their fully expanded form, one and only
  one SAID per ACDC. The direct (registry-less) case exists: an ACDC anchored by its own SAID in the
  issuer's KEL, no TEL, one state (`:1667`). The wire admits JSON, CBOR, MGPK, and CESR-native kinds
  and the presenter chooses — the verify path's accepted-kind set is a recorded, tested obligation
  (§6 T4), not an accident of what heti happens to mint.
- **Schema obligations:** `acdc.s` MUST equal the schema's `$id`, which MUST be a bare SAID over the
  schema (`:186`, `:210`); dialect is JSON Schema 2020-12; `$schema` is an identifier, never
  dereferenced (`:226`); schemas MUST be self-contained and static — non-local `$id`/`$ref` MUST NOT
  be used (`:194`, `:206`). This is heti's immutable tier verbatim: schemas keyed by SAID,
  pre-loaded, never fetched implicitly.
- **IPEX is explicitly non-normative** in this spec (`:1797`); the real IPEX spec is "being
  developed", and the verb table carries no REQUIRED/OPTIONAL markings, which the spec's own
  language treats as ecosystem-dependent subsetting license. This tranche ships `grant`→`admit`
  plus `spurn` — issuance and direct presentation — and defers the negotiation verbs
  (`apply`/`offer`/`agree`, the withheld-commitment metadata ACDC of `:172`, contract-consummation
  at `agree` per `:1866`) to a consumer that actually negotiates disclosure (tick `3fyx`). The
  Issuer Commitment Rule (`:1843`) binds regardless of choreography.
- **Presenter-binding is a capability, not a spec obligation** (`:312`, `:332`, `:344`; upstream
  record `5u4y`). heti specifies its own check (§7.2).
- **Edges:** the one hard MUST is conditional — a validator MUST match a **provided** far node's
  SAID against the edge's `n` and validate it against its schema(s) (`:1174`, `:1178`); chain
  validity policy is EGF-dependent (`:1113-1115`). Deferring edge verification and refusing by name
  is spec-honest (tick `2esz`).
- **Rules are Ricardian text** (`[d, u, l]`, `l` a string, no other fields, `:1298`). heti verifies
  section SAIDs and surfaces the text, nothing more — `@3pszqp`'s no-policy-seam rule arriving from
  the spec's own direction.

**What the spec leaves to the implementation** — each is now both a T1 `this.i` decision *and* an
upstream-facing record, so a future foreign implementer can find the question even if the keripy PR
stalls: latest-state determination and equal-`n` duplicity (`5qcy`, §7.3); `n` increment semantics
(`57ud`, §7.3); the anchor-seal acceptance set and multi-seal tolerance (`7skf`, tick `4qij`);
blind derivation (`3b5o`); presenter-binding (`5u4y`, §7.2); direct-vs-indirect discrimination
(§7.3 — heti's rule, not yet an upstream question).

**Spec text defects** found while reading — the plan's original six plus the panel's additions
(the `-T##`/`-S##` count code, the quadlet-misaligned `--a######`, and five more of the same
species) — are recorded per-defect in upstream-ledger `3nch`, one editorial PR's worth, for Daniel to
raise in his own words. heti tick `4aik` is the cross-reference.

## 4. In-flight work to account for

- **Upstream main moved past the pin.** The pin's merge-base with `WebOfTrust/keripy` main is
  `54af98aa`, 62 commits behind (measured 2026-08-14). Since then upstream merged #1609
  (app-tests-v2), #1578 (ipex-tests-examples), #1492 (multi-exn-v2), #1596 (dependency pins). In
  `src/keri/vdr` + `src/keri/vc` the divergence changes nothing (empty diff pin↔local-HEAD;
  merge-base→main touches only `acdc/ipexing.py` +45 lines and `webregbasing.py`), so the v1-stack
  findings above are pin-accurate — but the v2 IPEX surface T5 wraps is newer than the pin.
- **The pin already carries the v2 primitives.** `Blinder`, `regcept`/`blindate`/`acdcmap`, and the
  spec worked-example generator (`tests/spec/acdc/test_acdc_examples.py`, 3745 lines) are all
  present at `e77335c` — T0 is a sync, not a rescue.
- **The oracle honesty note (panel GOV-F1):** the spec branch's worked examples were synced *from*
  keripy, so testing against them is agreement with the reference implementation's lineage, not
  independent conformance. That is still worth having — the vectors are frozen in spec text, so
  drift between keripy-future and spec-text fails loud — but the plan does not claim more than
  that. True independence arrives only if the spec pins the derivations (`3b5o`); until then,
  registries heti issues are re-issuable if the published spec settles differently (a cheap
  consequence of upd-first: this tranche issues no blinded artifacts, so the lock-in the panel
  flagged (GOV-F2) attaches only to the deferred `7vhf` work).
- **bakobo/keripy local checkout** sits on a topic branch (`fix/ipex-offer-compact-artifact`) that
  is a sibling of the pin, not its ancestor — T0's merge happens on `bakobo/stack`, not on whatever
  is checked out.

## 5. What exists today, measured not guessed

Measured against the pin and upstream main on 2026-08-14:

- **heti mints v2 KELs already.** `Lockbox.mint` → `makeHab` with no version argument
  (`src/heti/anchored/produce/lockbox.py:442`); the fork's default is `Vrsn_2_0`
  (`keri/app/habbing.py:899`, `keri/kering.py:24`).
- **The KEL-side anchor primitive exists.** `OwnFacet.anchor(seals=[...])` writes seals into an
  interaction event, preserving order (`src/heti/anchored/produce/facets.py:229-245`, `@0jqunqv7`).
  Registry events ride it unchanged — a registry seal is `{s, d}`, and `anchor` does not interpret
  seal contents.
- **The consume half's machinery generalizes.** Watcher-set gather with corroboration
  (`@7xvdw8yv`), the OOBI route with query fallback (`@9ffgeyjj`), escrow fixed-point replay
  (`@3gx32zqn`), and delegation-chain verification all operate on KELs — and the registry verifier
  needs two of them fetched fresh: the issuer's (anchors) and, on the IPEX path, the presenter's
  (§7.2).
- **Nothing consumes a v2 registry event anywhere.** At upstream main and at the pin,
  `keri/acdc/registring.py` and siblings are docstring-only stubs; `grep` for
  `Ilks.rip`/`Ilks.bup`/`Ilks.upd` consumption outside `messaging.py`/`serdering.py`/`kering.py`
  returns only the `__init__` re-export. `RegBaser` defines `evts/ancs/tels/heads/maes/ooes` and
  nothing populates them.
- **v2 IPEX exists and is real** — builders and handlers in `keri/acdc/ipexing.py`, artifacts as
  CESR nested substreams keyed by SAID, exercised by upstream's `tests/acdc/` suite including a
  registry-lifecycle-through-IPEX example whose grant carries `acdc` + `bup` + `rip` in one message.
  Its tests confirm state by unblinding with the shared salt — the issuer/holder's own view; the
  verifier's view is the gap T2 fills. **One landmine, panel-verified:** the pinned `Exchanger`
  verifies an exn's signatures against the establishment event the *signer names*, with no currency
  check (`keri/peer/exchanging.py:107-108`) — a grant signed with rotated-away keys verifies even
  against a fresh KEL. heti's presenter-binding therefore checks against **current** key state
  (§7.2); the defect is recorded upstream (upstream-ledger `5lnt`).
- **The GCD schema is v1-shaped** (`bakobo/schema/gcd/gcd.schema.json`: `ri` field, v1 ordering,
  edges optional, rules required) — hence `25ra`, and hence tick `3qtb` so the real-schema proof
  survives this tranche's closure.

## 6. The plan

**T0 — Sync the fork, re-pin heti (tick `72fi`).** Merge upstream main into `bakobo/stack`,
preserving the bakobo-side contributions; re-pin heti to the merge commit. Oracles, both required:
the merged bakobo/keripy suite and heti's suite green, **and byte-level wire parity** — the spec
worked-example generator's output byte-identical before and after the merge, and upstream-owned
wire tests (`tests/acdc/`, `tests/spec/acdc/`) adopted unmodified — because the conflict surface
includes `core/parsing.py` and `kering.py`, the version-string and cold-start sniff layers where a
suite-green merge can still change bytes (panel CSR-F4). A pin bump is a reviewed event with its
own commit, per `@v7k2np`.

**T1 — Design, recorded in `this.i` before any code.** The decisions this tranche forces, each its
own node: v2-first and why (the three measured facts in §1, the intra-ecosystem scope line);
unblinded-first production with blindable deferred as one package (`7vhf`); the registry verifier
lives in bakobo/keripy as an upstream contribution, stating both the heti-minimal core and the
delta the upstream shape adds (§7.5), so the investment is a recorded decision; IPEX lands in heti
— `grant`/`admit`/`spurn` now, negotiation verbs deferred (`3fyx`) — closing `@vyv56d`'s open
question, with the glossary's `heti` entry amended in-band; the `verify_acdc` name and the
affidavit/credential split (`@9c4etmmp` sharpened: bytes-verification is honest for affidavit-style
evidence and issuer-side checks; presenter-bound verification rides IPEX); the latest-state rule,
`n = prior + 1`, and direct-vs-indirect discrimination (§7.3); the seal acceptance set (couple +
bare digest accepted by digest match, SMT-root refused by name, `4qij`); `rd` policy — heti-issued
ACDCs always carry `rd`; an `rd`-less ACDC verifies with the weaker one-directional binding named
in the verdict; `recency` semantics (§7.1); presenter-binding against current key state (§7.2);
the serialization kind heti mints (`acm`/JSON vs `act`/CESR-native, measured against IPEX and GCD
needs) and the kinds `verify_acdc` accepts (all four the spec admits, tested); the upstream-defect
discipline (§7.6) adopted as standing practice.

**T2 — The v2 registry verifier, in bakobo/keripy (tick `5s42`).** Fill `registring.py` in keripy's
idiom, **verification core first, ingest shell second** — the party-side core (given a `rip`+update
chain, TEL evidence, and the issuer's KEL: verify fields, chain, anchors, state) is what T3–T6
consume and lands first; the `RegBaser` ingest node (`tels`/`heads` commit markers, `maes`/`ooes`
escrows with drain logic) follows as the upstream-shaped shell, so a stall in PR shaping cannot
strand the tranche's critical path. Named obligations: field/order/SAID validation via `SerderACDC`;
chain rules (`n = prior + 1` from `"0"`, `p` = prior `d`, `rd` = `rip.d`); anchor verification
against the issuer's KEL — seal present at the referenced KEL event (couple or bare digest, matched
by digest, `seal.s` a lookup hint; SMT-root refused by name), controller AID == `rip.i`, multiple
seals per event tolerated; **the binding equalities `td == acdc.d` and, when the ACDC carries it,
`acdc.rd == rip.d`**; the latest-state rule of §7.3; and BLID verification of a disclosed blinded
block (`Blinder`-based, salt never an input) for `bup` registries met in the wild. Adversarial
tests: unanchored event, anchor in a stranger's KEL, `n` gap, forked registry at equal `n`, blind
that does not reproduce the BLID, **the SEC-F1 substitution** (revoked ACDC presented with a
sibling registry's issued chain), and **the parallel-registry equivocation** (two registries whose
updates both commit `td` = the same ACDC). Conformance tests against the spec text's BLID vectors,
with §4's honesty note about their lineage. Delivered as a branch on bakobo/keripy shaped for a
`WebOfTrust/keripy` PR — Daniel opens it when he judges it ready; heti is not blocked on its fate.

**T3 — Produce half: the registry lifecycle (tick `2ett`).** `OwnFacet.create_registry()` builds a
`rip` and anchors it; `Registry.issue(...)` builds the ACDC (`acdcmap`, most-compact SAID, `rd`
always present), the `upd` binding it as issued, anchors, and yields the conveyable artifacts as
genus-pinned bytes — ACDC, TEL events, and the anchor's KEL evidence, the same
bytes-are-the-artifact shape as `@8vhr5458`; `Registry.revoke(...)` builds and anchors the revoking
`upd`. **Unblinded registries only** (`7vhf` holds the blindable package: salt custody at core
tier, the discloser handoff ceremony, churn). Settle-then-stop governs every mutator; witnessing
completes at toad off receipt counts, as ever.

**T4 — Verify half: `verify_acdc` (closes `2lpy`, `3bz4`, `5hmx`).** A party-side operation taking
bytes, in any of the four serialization kinds the spec admits: verify the ACDC's most-compact-form
SAID and schema (`s` == `$id`, `$id` a bare SAID over the pre-loaded schema, 2020-12
identifier-only); verify the registry chain, every anchor, and **all three binding checks**
(controller == `rip.i`, `td == acdc.d`, `rd == rip.d` when present) through the T2 core against KEL
evidence heti gathered itself; establish state (`upd` in the clear; `bup` from a disclosed blind);
refuse a revoked ACDC by name; refuse edge-bearing ACDCs by name (`2esz`); discriminate the direct
registry-less case by §7.3's rule and refuse direct/registry conflicts by name; report an `rd`-less
ACDC's weaker binding in the verdict. `recency` is a required keyword with no default, `TypeError`
when absent (catalogue row C3 finally exercised); its meaning per §7.1. The verdict carries what
was verified — TEL head position, per-AID KEL as-of, the silence caveat — never a policy
conclusion, per `@nh3txp`/`@tynop7`.

**T5 — IPEX, in heti (tick `4a22`).** Issuance and direct presentation: `grant` → `admit`, with
`spurn` as the refusal; negotiation verbs deferred (`3fyx`), requested ones refused by name.
Presenter-binding at grant-verification time: the grant's signature verifies against the **current**
key state of the AID named `a.i` — not the signer-named establishment event keripy's `Exchanger`
trusts (upstream-ledger `5lnt`) — with the issuee's KEL gathered through the same watcher-set machinery,
under the same `recency`, reported with its own as-of in the verdict (§7.2). `admit` is the
non-repudiable receipt; terms the recipient must sign ride the grant/admit pair until a negotiating
consumer brings `agree` (`@9c4etmmp`'s governance intent, honored at the strength the shipped verbs
provide). heti plays both parties in tests, as the delegation ceremony did.

**T6 — The GCD end-to-end, and debts.** Issue and verify a real credential through the whole stack
— the GCD if `25ra` has landed in bakobo/schema, a test schema of the same shape if not, with tick
`3qtb` keeping the real-schema proof owed past tranche closure. Close `2lpy`, `3bz4`, `5hmx`.
Revisit `2rpm`'s harness if imbu needs the kit to grow credential recipes.

Sequencing note: T2 is the largest and the riskiest, and T3 cannot be *proven* without it, so T2
leads after T1 — core before shell, per its own milestone order. T3 and T4 then land against it, T5
composes them, T6 proves the composition. If T2's upstream shaping stalls, the fallback recorded
now: the verifier core moves into heti unchanged and the keripy branch becomes a later extraction.

## 7. Research findings that settle design questions

### 7.1 Recency: freshness is the KEL's, currency is the evidence's

The volatile tier (`@j5r4mt`) was specified against v1 intuitions — poll a TEL, demand the answer
be fresh. What heti can honestly promise, it already owns: the issuer's KEL, fetched through the
watcher set with corroboration. Every TEL event MUST be anchored there (`:1669`), so the KEL's
freshness bounds the registry's *verifiable* state. `recency` on `verify_acdc` therefore means:
**the KEL evidence used to verify the anchors must have been observed within this window** — refuse
(retryably) when it is staler. What `recency` cannot mean is "no newer revocation exists": a later
update's seal in a fresh KEL is not attributable to this registry without its event (a seal is
`{s, d}`), and the spec's own answer to withheld updates is refusal-to-transact policy (`:2323`),
which belongs to the caller, not to heti (`@3pszqp`). The verdict carries the verified head's
position and the silence caveat — the same omission honesty as `Agreement.silent` (`@oiuds2`).
This is `@tax6he`'s prediction arriving on schedule: the falsifier attached to the TEL slice is
the withheld revocation, answered by explicit as-of reporting, not by pretending freshness the
artifact class cannot provide. Unblinded registries narrow the gap without closing it — a public
`upd` chain can be fetched and re-fetched, but omission of the newest event is still only bounded,
never excluded, by KEL freshness. One sharpening recorded for T1: when the evidence in hand *does*
contain a later verifying event than the one the presenter relies on, the later state wins —
evidence is evidence.

### 7.2 Presenter-binding: heti's check, against current key state, with its own as-of

The spec grants the issuee the *capability* of verifiable presentation (`:312`) and never obligates
the check (`5u4y`). heti specifies it: for a targeted ACDC presented through IPEX, the grant's
signature MUST verify against the **current key state** of the AID named `a.i`, or the exchange is
refused by name. Current, not signer-named: the pinned `Exchanger` validates exn signatures against
whatever establishment event the signer references (`keri/peer/exchanging.py:107-108`), which
admits rotated-away keys — the superseded-key window `5lnt` records. The issuee's KEL is gathered
through the same watcher-set/corroboration machinery as the issuer's, governed by the same
`recency`, and the verdict reports **each** KEL observation's as-of, not just the issuer's. For
untargeted ACDCs there is nothing to bind to (`:332`): they are affidavit-style evidence and
`verify_acdc`'s bytes path serves them honestly. That is the credential/affidavit line `@9c4etmmp`
drew, now with the spec's own vocabulary under it.

### 7.3 Latest-state, `n`, and case discrimination — heti's rules where the spec is silent

Recorded at T1 as heti's own rules, each with an upstream question filed so other implementers can
find the gap (`5qcy`, `57ud`):

- **Latest-state:** the registry's state is the state at the **highest-`n` event that
  chain-verifies from the `rip` and whose anchor verifies in the issuer's KEL** — `@3j4skx`'s
  "highest-sn state cryptographically valid on its own evidence", applied to TELs. Two verifying
  events at the same `n` are registry duplicity: refuse, name it, no ordering of evidence may hide
  it (`@d6gxvs`). An event whose anchor is missing establishes nothing and reads as retryable.
- **Sequence numbers:** `n = prior + 1`, exactly — the gap-permitting reading of `:2023` loses to
  `:2135`'s increment language, and a gapped chain is refused as malformed rather than escrowed
  forever.
- **Direct vs indirect:** registry evidence for the ACDC's SAID **elects the indirect path**; the
  direct case (seal = the ACDC's own SAID, `:1667`) applies only when no registry evidence exists
  for that SAID; evidence that the same ACDC is both directly anchored and registry-governed is a
  conflict refused by name — the §7.3 duplicity posture, one level up. An `rd`-less ACDC
  (`:2019`) verifies with the binding direction it actually has — the update's `td` commits
  registry→ACDC, nothing commits ACDC→registry — and the verdict names that weaker basis so the
  caller's policy can care or not.

### 7.4 The blindable package stays together, and stays deferred

Daniel's call (2026-08-14): unblinded first, because the blinded form is still settling. What the
panel established, and `7vhf` preserves so the deferred work lands whole rather than piecemeal: the
salt is key-grade material and belongs at the lockbox's **core tier**, never returned by any API;
the custody invariant is scoped to **issuer-side** salts, because the spec's designated-discloser
model is two-party custody (`:2133`) and an issuer-only reading would steer holder disclosure into
per-event blind provisioning — a holder-to-issuer usage-correlation channel, the exact family the
Observer/Registrar split exists to prevent; the handoff is a lockbox-to-lockbox ceremony; and no-op
blind-rotation churn is not garnish but the mechanism itself — without it, observer-decorrelation
and knowledge-decay are false (`:2131`, `:2135`, `:2137`). None of it is built this tranche; all of
it is recorded so the tranche that builds it starts from the panel's findings rather than
rediscovering them.

### 7.5 Where the verifier code lives, and what the upstream shape costs

T2's code serves keripy (idiom, `RegBaser`, upstream reviewability) and heti (which wraps it through
the lockbox/scratch patterns and never leaks a keripy handle, `@3qsuwul8`). The heti-minimal core
is the verification loop itself — chain + anchors + bindings + state over supplied evidence — and
that is most of what `2lpy`/`3bz4`/`5hmx` need; the delta the upstream shape adds is the ingest
node (`RegBaser` commit markers, `maes`/`ooes` escrow drains, keripy-style test dressing), bounded
and second in the milestone order, so the cost is visible and severable rather than entangled
(panel SKP-F3). The seam: keripy-side code owns event processing and storage; heti-side code owns
gathering, policy-free verdicts, error taxonomy, and `recency`. Nothing heti-flavored goes in the
keripy branch, so the PR stands on keripy's own terms.

### 7.6 The upstream-defect discipline (standing, this tranche forward)

Daniel's directive, 2026-08-14: defects found in upstream artifacts must be captured in a
disciplined, upstream-facing way — record guaranteed, contribution preferred — not accumulated as
project-local lore. The method, using machinery that already exists:

- **upstream-ledger is the upstream ledger of record.** One tick per defect or contribution, in its
  existing idiom ("Raise ACDC spec issue: …", "keripy #NNNN: …"), citing file:line evidence at a
  named commit. Pure-editorial defects batch into one PR-shaped tick (a PR is one act); substantive
  gaps get one tick each because each needs its own argument.
- **heti ticks hold only heti-local debt** — what heti must build, tolerate, or remember — and
  cross-reference upstream-ledger ids where an upstream item exists. `4aik` is the pattern: it now points
  at the twelve upstream-ledger entries this planning pass minted and closes on their disposition, not on
  the upstream's response.
- **Daniel performs every upstream act.** WebOfTrust and trustoverip are covered by the standing
  no-post rule; bakobo/keripy branches are prepared for him; issue and PR text is drafted to
  `/tmp` only when he asks for it.
- **The gate check:** at each tranche's retro, sweep the tranche's findings and confirm every
  upstream-relevant one has a upstream-ledger entry — the same nothing-without-a-disposition rule §9
  applies inside the plan, extended one ledger out.

## 8. Precondition: the T0 sync, scoped

Audited 2026-08-14. `bakobo/stack` (the pin's branch) and upstream main are divergent siblings —
the pin carries bakobo work upstream lacks (e.g. `MisdigestError`), upstream carries 62 commits the
pin lacks. The merge is real but bounded: the conflict surface concentrates in `acdc/ipexing.py`,
`peer/exchanging.py`, `core/parsing.py`, `db/basing.py`, `kering.py` — the v2 IPEX lineage both
sides touched. Because `parsing.py` and `kering.py` are wire-format layers, suite-green is not a
sufficient oracle; T0 adds the byte-level parity checks named in §6. Push of `bakobo/stack` and the
pin-bump commit are ordinary gated acts.

## 9. Every finding, and what happens to it

Nothing above is left as knowledge without a disposition. Panel findings are cited by id; the full
record is `reviews/2026-08-14-acdc-plan/`.

**Inside the tranche** — the plan is the ticket:

| finding | where it lands |
|---|---|
| pin 62 commits behind; v2 IPEX newer than pin | T0, tick `72fi` |
| suite-green insufficient over wire-layer conflicts (CSR-F4) | T0 byte-parity oracle |
| no v2 registry verifier exists anywhere | T2, tick `5s42` |
| `td == acdc.d` / `rd == rip.d` binding checks + substitution vector (SEC-F1) | §3, T2, T4 — named obligations and adversarial tests |
| seal acceptance set unpinned (SPC-F1) | T1 node; couple + bare digest accepted, SMT refused (tick `4qij`); tension upstream in `3nch`/`7skf` |
| blindable privacy claims vs unscheduled churn (PRV-F1); salt tier contradiction (PRV-F2); discloser-handoff foreclosure (PRV-F3); strata conflation (PRV-F5); blindable-by-default unjustified (SKP-F1) | **unblinded-first** (Daniel, 2026-08-14); the whole blindable package with corrected custody design on tick `7vhf`; §1 claims narrowed |
| presenter key-state gathering/recency/as-of unspecified (SEC-F3) + keripy exn currency gap | §7.2, T5; upstream record `5lnt` |
| `rd` policy undecided (PRV-F4) | T1 node: heti always carries `rd`; `rd`-less verifies with named weaker binding; parallel-registry adversarial case in T2 |
| `n` semantics ambiguous (SPC-F3) | T1 pins `prior + 1`; upstream record `57ud` |
| direct-vs-indirect discrimination (SPC-F4) | T1 node, §7.3 rule |
| IPEX negotiation verbs ahead of demand (SKP-F2) | T5 subsetting; tick `3fyx` |
| upstream-shape cost unweighed (SKP-F3) | §7.5 delta statement; T2 core-first milestone order |
| conformance-oracle circularity (GOV-F1) | §4 honesty note |
| blind-derivation lock-in (GOV-F2) | mooted this tranche by upd-first; carried on `7vhf` + `3b5o` for the tranche that blinds |
| fork-local semantics invisible to other implementers (GOV-F3) | every implementation-defined rule now has a upstream-ledger record (`5qcy`, `57ud`, `7skf`, `5u4y`, `3b5o`) |
| count-code and label defects (CSR-F1, CSR-F2) | §3 corrected; upstream in `3nch` |
| verify-side accepted kinds unrecorded (CSR-F3) | T1 node; T4 obligation + tests |
| tranche can close without the real consumer (SKP-F4) | tick `3qtb`, survives closure |
| ecosystem-of-one scope unstated (GOV-F4) | §1 scope line |
| five additional spec defects (SPC-F5) | upstream in `3nch` |

**Outliving the tranche** — each has a tick, and each says what would close it:

- **`7vhf`** — the blindable production package (salt custody at core tier, issuer-side scope,
  handoff ceremony, churn). Closes when a consumer demonstrably needs hidden state and the package
  lands whole.
- **`3fyx`** — IPEX negotiation verbs. Closes when a consumer negotiates disclosure.
- **`4qij`** — SMT-anchored registries. Closes when a real registry anchors via Merkle roots and
  heti implements inclusion proofs.
- **`3qtb`** — the GCD on its real schema, end to end. Closes only on the real thing.
- **`2esz`** — *closed 2026-09-15.* arf-interop was the consumer; `@7glgxqpp` surfaces an `E1E`
  edge unwalked rather than verifying it. Actually walking a chain is `673b`, still open.
- **`4aik`** — the cross-reference to upstream-ledger's twelve upstream records. Closes when each is
  dispositioned (raised, or deliberately held) — not when upstream responds.
- **`25ra`** (bakobo/schema) — the GCD's v2 revision. Closes in that repo; `3qtb` consumes it.
- **The upstream PR itself** — prepared by T2, opened by Daniel; its fate does not block heti.

**Unblocked rather than owed:** the choreography question (`@vyv56d`) — IPEX lands in heti by
decision of this tranche, and the glossary's `heti` entry is amended in-band at T1 to say so.
