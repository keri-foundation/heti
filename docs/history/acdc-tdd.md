> This is a working paper from heti's development, kept for its history. It is not maintained, it may describe things that have since changed, and it cites the project's internal records freely. The current documentation starts at the [README](../../README.md).

# Test strategy for the ACDC tranche

> **Superseded in part (2026-10-14).** heti no longer issues or accepts `upd`, and there is no person-created registry: every credential gets a registry of its own with blinded state, ingested through keripy's issuer engine (`this.i` @7dcltme4, @7xcwp495, @52nmpc23, @8phxpyt7). The rows below that name `upd`, `create_registry` or `Registry.issue`/`revoke` record the tranche as it was built, not heti as it is.

*Approval gate: `dev/methodology.md` §5 step 6 requires this be approved before implementation.
Coverage target is unchanged — 100% branch of new heti code, CI-enforced; the keripy-side verifier
(T2) is tested in keripy's own suite and idiom, but its rows are argued **here**, because the design
surface is heti's responsibility even when the code's address is the fork. The tranche's shape and
the research behind it are in [`acdc-plan.md`](acdc-plan.md); this is the catalogue. Derived from
`this.i`: the `V` group's nodes are the T1 decisions the plan names (recorded before the code that
implements them); later groups' nodes are recorded as each group is reached.*

Group letters continue the earlier catalogues' and do not reuse any of `P M R A S O L X W E C D G
K`. **[D]** marks a row whose failure would be a *design* defect rather than a coding one — the
rows worth arguing about before they are written.

## 1. What makes this tranche different from the last three

The consume half's adversarial cases were byte strings; produce's were state and races;
delegation's were relationships. The ACDC tranche's are **substitutions between artifacts that are
each individually valid**: a real ACDC presented with a different registry's real chain, a real
chain anchored in the wrong party's real KEL, a real update whose transaction SAID names a sibling
credential. Every artifact verifies alone; the defect is in a binding *between* artifacts — which
is why the panel's SEC-F1 finding survived every check rev 1 of the plan named. The rows below are
organized around bindings first, artifacts second.

Two mechanics carry over and one is new. Valid material is built with keripy's own builders —
`regcept`/`blindate`/`acdcmap` for registry artifacts, real habs and `interact`/`rotate` for the
anchoring KELs — and adversarial cases are reached by **named mutation operators**, never
hand-rolled events (`@4zqk7d`). The spec text's BLID vectors (`spec-body.md:2166-2170`,
`:2209-2213`) join the suite as conformance anchors, with the plan §4's honesty note standing: they
share keripy's lineage, so they defend against drift, not against shared error. The new mechanic is
that this tranche's tests live in **two repos**: the `V` rows land as keripy-style tests on the T2
branch in bakobo/keripy (so the upstream PR carries its own evidence), and every later group lands
in heti's suite under heti's coverage gate. A `V` row that heti's wrap depends on gets re-taken
through `verify_acdc` when T4's group is catalogued — the same duplication discipline as
delegation's C19: unit-level proof in one place, wire-level proof in the other.

## 2. The registry verifier (`V`) — T2, tick `5s42`

The verifier's obligations, per plan §6 T2 and the rules §7.3 pins. "Refused" always means a named
refusal — the specific error, never a generic failure — and establishing nothing retryably is
distinct from refusing permanently, per the house error grammar.

Chain and fields:

| # | Scenario | Expected |
|---|---|---|
| V1 | **[D]** `rip` → `upd`(issued), both anchored | Verifies; state *issued* at head `n` 1 |
| V2 | **[D]** V1 plus a revoking `upd`, anchored | State *revoked* at head `n` 2 |
| V3 | `rip` whose `n` is not `"0"` | Refused, malformed |
| V4 | **[D]** A chain with an `n` gap (0, 2) | Refused, malformed — `n = prior + 1` exactly (§7.3); a gap is not an escrow candidate |
| V5 | An update whose `p` is not the prior event's `d` | Refused, malformed |
| V6 | An update whose `rd` is not the `rip`'s `d` | Refused, malformed |
| V7 | Field-order and SAID mutations across all three event types | Each refused by `SerderACDC`'s validation — one row standing for the mutation battery |

Anchors (the `2lpy` core):

| # | Scenario | Expected |
|---|---|---|
| V8 | **[D]** An update never anchored in the issuer's KEL | Establishes nothing, **retryably** — the anchor may be in flight (the `maes` posture) |
| V9 | **[D]** Every event anchored, but in a KEL whose controller is not `rip.i` | Refused — an endorsement is not a commitment (`:2015`), and the refusal names the mismatch |
| V10 | **[D]** A seal carrying only the digest, no `s` | Accepted — matched by digest; `seal.s` is a lookup hint, never load-bearing |
| V11 | **[D]** The anchoring KEL event carries several seals, ours among them | Accepted — multi-seal tolerance is required (`:2924`) |
| V12 | **[D]** A registry whose "anchor" is an SMT root (digest matching no TEL event SAID, per `:2916`) | Refused **by name** (tick `4qij`) — not a generic "unanchored" |
| V13 | A seal reference naming a KEL event that does not contain the seal | Establishes nothing, retryably — indistinguishable from an anchor not yet gathered |

Bindings — the substitution family (panel SEC-F1, PRV-F4):

| # | Scenario | Expected |
|---|---|---|
| V14 | **[D]** Revoked ACDC-A presented with sibling registry RB's genuine *issued* chain, same issuer | Refused: `td != acdc.d`. Every other check passes by construction; this row is the tranche's reason to exist |
| V15 | **[D]** ACDC carrying `rd` that is not the presented `rip`'s `d` | Refused: the mutual binding fails |
| V16 | **[D]** An `rd`-less ACDC, chain's `td` matches | Verifies, and the verdict **names the one-directional binding** (registry→ACDC only) so the caller's policy can care |
| V17 | **[D]** Evidence containing two registries by one issuer, both committing `td` = the same ACDC, states disagreeing | Refused as a conflict — parallel-registry equivocation is duplicity one level up (§7.3) |

Latest-state and duplicity:

| # | Scenario | Expected |
|---|---|---|
| V18 | **[D]** Two verifying events at equal `n`, both anchored | Refused as registry duplicity, in **both** evidence orders (`@d6gxvs`'s discipline applied to TELs) |
| V19 | **[D]** Evidence holding a later verifying event than the one the presenter relies on | The later state wins — evidence is evidence (§7.1) |

Blinded registries, verify-side (production is deferred, `7vhf`; verification is not):

| # | Scenario | Expected |
|---|---|---|
| V20 | **[D]** A `bup` chain with a disclosed blinded block that reproduces the BLID | State established from the disclosed `ts` |
| V21 | A disclosed block that does not reproduce the anchored `b` | Refused — the disclosure proves nothing |
| V22 | The spec text's BLID vectors (placeholder and issued) | Reproduced exactly — the conformance anchor, lineage caveat and all |
| V23 | **[D]** The verify path's API surface | No parameter anywhere accepts a salt — the salt's absence from the signature is itself the row |
| V24 | A registry mixing `upd` and `bup` (`:1962`) | Verifies; the mixed history is one chain, not two |

V14 and V17 are the rows the review panel bought. V4, V10, V12 are heti's own rules where the spec
is silent, each with its upstream question already filed (upstream-ledger `57ud`, `7skf`) so a future
implementer can find the fork in the road.

## 3. The registry lifecycle (`Y`) — T3, tick `2ett`

Derived from `@7wd9j4m4`. The group's standing oracle: everything the produce half issues must
verify through `keri.acdc.registring.vet()` — the T2 core, itself proven against the spec text's
vectors — so a `Y` row's "verifies" always means "through the fork's verifier", never through
produce-side bookkeeping.

| # | Scenario | Expected |
|---|---|---|
| Y1 | **[D]** `create_registry()` on an OwnFacet | A `rip` built and anchored (the `{s, d}` couple through `anchor(seals=…)`), settled at toad; a `Registry` with `regid` = the rip's SAID |
| Y2 | **[D]** `Registry.issue(...)` | An acm/JSON ACDC (`rd` present, most-compact SAID) plus an anchored `upd`(issued); the returned artifacts are genus-pinned bytes; the whole package `vet()`s to *issued* |
| Y3 | **[D]** `Registry.revoke(...)` | An anchored `upd`(revoked); `vet()` reports *revoked* at the new head |
| Y4 | **[D]** A mutator while the prior anchor sits short of toad | Resumes receipting for the prior act and creates nothing new — settle-then-stop (`@0jqunqv7`), the registry's version of M-group discipline |
| Y5 | **[D]** Lockbox closed and reopened | The registry, its chain, and its settle state survive — `RegBaser` lives in the lockbox's environment, `tels`/`heads` are the settle state |
| Y6 | **[D]** Two registries on one facet; a registry on a second facet | Both listed for their own facet only — facet isolation (`@3v6pr7st`) extends to registries |
| Y7 | `issue` against a schema absent from the immutable tier | Refused by name before anything anchors — an issuer that cannot validate its own ACDC must not commit it |
| Y8 | `revoke` on an already-revoked credential | Refused by name; the chain gains nothing |
| Y9 | **[D]** The artifact bytes, parsed standalone | A fresh consumer establishes issuer KEL, chain, and state from the bytes alone — the caller-carries-the-bytes shape (`@8vhr5458`) |
| Y10 | `create_registry` on an unapproved delegated facet | Refused — the K3 rule (nothing a validator could accept may be emitted) reaches registries |

## 4. verify_acdc (`F`) — T4, closes `2lpy`, `3bz4`, `5hmx`

Derived from `@5j6lwe52` over the rules `@89kk7cft`, `@3t2th0fp`, `@2ce9tr0y` pin. The party
verifies from bytes it was handed plus KELs it gathered itself; every registry judgment routes
through the fork's verifier, so the F rows test heti's wrap — gathering, recency, verdict honesty,
error taxonomy — not a second implementation of the V rows.

| # | Scenario | Expected |
|---|---|---|
| F1 | **[D]** A Y2 issuance's artifacts, issuer's witnesses live | Verifies to *issued*; verdict carries head position, mutual binding, and the issuer KEL's as-of |
| F2 | **[D]** After Y3's revocation | Refused by name — revoked is a refusal, never a warning (the anti-keripy-L3 row) |
| F3 | A revocation-consulting call with no `recency` | `TypeError` — the C3 row from `anchored-tdd.md`, finally exercised |
| F4 | **[D]** KEL evidence older than `recency` | Retryable staleness refusal naming the bound; a fresh gather clears it |
| F5 | **[D]** The V14 substitution, re-taken through `verify_acdc` | Refused: `td != acdc.d` — wire-level proof of the unit-level V row |
| F6 | **[D]** An `rd`-less ACDC | Verifies; verdict names the one-directional binding |
| F7 | An edge heti cannot accept unwalked | Refused by name, before any gather. Narrowed by `@7glgxqpp`: an `E1E` edge is now accepted and surfaced as `unwalked_edges`; every other operator, and every edge heti cannot read, still refuses |
| F8 | **[D]** The same ACDC in a non-JSON kind (CBOR) | Verifies identically — the verify path is wider than the mint choice (`@2ce9tr0y`) |
| F9 | **[D]** A direct (registry-less) ACDC, its SAID sealed in the issuer's KEL | Verifies as *anchored*, one state; no TEL required (`@89kk7cft` direct case) |
| F10 | **[D]** Evidence of both a direct seal and a registry for one SAID | Refused as a conflict, by name |
| F11 | **[D]** A targeted ACDC verified from bytes | Verifies; the verdict carries **no presenter-binding field at all** — absent, not false |
| F12 | `verify_acdc` against a schema absent from the immutable tier | Refused by name before gathering |
| F13 | Rules section present | Its SAID verifies; the text is surfaced in the verdict; nothing is interpreted |

## 5. Still to be written

## 5. IPEX grant, admit, spurn (`I`) — T5, tick `4a22`

Derived from `@8ht325vx` and `@8sgnrd8g`. Two lockboxes, both real, the caller carrying every
byte — the delegation ceremony's shape with credentials in the envelope. Admitting IS verifying.

| # | Scenario | Expected |
|---|---|---|
| I1 | **[D]** Issuer grants a fresh issuance to the issuee; issuee admits | Grant and admit both genus-pinned bytes; the admit verifies end to end — registry judgment plus the grant signature — before it signs |
| I2 | **[D]** The issuee (holder) re-grants to a third-party verifier; verifier admits | Presenter-binding: the grant's signature verifies against the **current** key state of `a.i`, gathered fresh |
| I3 | **[D]** The holder rotates, then presents a grant signed with the old keys | Refused by name — the superseded-key window (upstream-ledger `5lnt`) closed; keripy's signer-named-event check would have passed this |
| I4 | **[D]** A grant of a revoked credential | admit refuses by name; nothing is signed |
| I5 | **[D]** A non-issuee presents a targeted ACDC (signature by a stranger AID) | Refused by name — the substitution presenter case |
| I6 | **[D]** A grant of an untargeted ACDC | Admits; the verdict carries no presenter field — affidavit posture through the ceremony (`@8wgrc4ld`) |
| I7 | spurn on any received grant | A signed refusal that asserts nothing about the grant's validity |
| I8 | **[D]** apply/offer/agree requested | Refused by name (`3fyx`) — the deferral is a tested behavior, not an absence |
| I9 | A grant whose nested substream SAIDs do not match its `a` section | Refused as malformed before any gathering |
| I10 | **[D]** The full loop as three real lockboxes (issuer, holder, verifier) over real witnesses | Issue → grant → admit → re-grant → admit, every artifact conveyed as bytes by the test itself |

## 6. The end-to-end (`Z`) — T6, tick `3qtb` partially

The composition proof over a **GCD-shaped** test schema: targeted (an issuee in `a.i`), rules
block required, edges absent, saidified 2020-12 — the same silhouette as
`bakobo/schema/gcd/gcd.schema.json` will have after its v2 revision (`25ra`). Tick `3qtb` stays
open until the real schema replaces the stand-in; these rows are written so that swap is a
fixture change, not a test change.

| # | Scenario | Expected |
|---|---|---|
| Z1 | **[D]** The whole life: issuer mints facet + registry, learns the schema, issues; grant→admit to the holder; holder re-grants; verifier admits under `recency` | Green end to end, three real lockboxes, real witnesses, every byte test-conveyed |
| Z2 | **[D]** Revocation propagates: issuer revokes; the holder's re-presentation of the same grant artifacts | Verifier's admit refuses by name — the revocation reached a party the issuer never spoke to |
| Z3 | **[D]** The verifier's lockbox closes and reopens; the same presentation re-verifies | Fresh gather under `recency`; the verdict's as-of is new — nothing rides stale session state |
| Z4 | The rules text of the GCD-shaped credential | Surfaced in the verdict at every hop, never interpreted at any |

## 7. Still to be written

Nothing — the tranche's groups are all catalogued. Deferred work carries its own tick (`2esz`
edges, `3fyx` negotiation, `7vhf` blindable production, `4qij` SMT anchors, `3qtb` the real GCD).
