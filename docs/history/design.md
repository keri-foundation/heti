> This is a working paper from heti's development, kept for its history. It is not maintained, it may describe things that have since changed, and it cites the project's internal records freely. The current documentation starts at the [README](../../README.md).

# heti — design

*Derived narrative of `this.i` (the source of truth). Where this doc and `this.i` disagree, `this.i`
wins. Grounded in imbu/docs (architecture, authority, ecosystem, identity-and-homes),
`[private reference]`, `[private reference]`, the retrograde-attack argument in
`[private reference]`, and the RFC-9421 convention as actually implemented in keria + signify-ts.*

## 1. Purpose

Let any Bakobo process **participate in a KERI/ACDC verifiable ecosystem** — prove things (sign,
issue, present) and verify things others present — as an ergonomic party runtime over keripy. imbu's
own architecture reserves this space: "everything below the intent-boundary layer is reused, not
reinvented." Today that "below" is raw keripy; heti fills the gap between raw keripy and imbu's
`Agent`. (`this.i` root goal `@q4m7tk`.)

## 2. Consumers

imbu's `Agent`; stewards (prove their own authority, verify colleagues', mint/among worker tokens);
**cesrview** (inspect/validate); future web apps and CLIs;
and — as a deliberately-preserved posture — **external integrators** who call an imbu API and want to
verify the answer without adopting KERI themselves. Consumers are Python-side; the veridian wallet
(TS/signify) interoperates over the wire, not by sharing this code.

## 3. The seam: ephemeral vs anchored evidence

The layering cut is **not** prove-vs-verify, and **not** keyless-vs-keyed. Both are false seams:

- An interactive (IPEX) verifier must own an AID and sign its own requests, so a "verifier" is a
  party, not a keyless role.
- There is no keyless operation: even a bare verify uses a key (just one the verifier doesn't
  *manage*), and a bare Ed25519 keypair can be *rendered as* a non-transferable AID.
- Every signature is accountable in the moment, so accountability is not the line either.

The seam that survives is **evidentiary strength — ephemeral vs anchored** (`[private reference]`).
A raw signature answers only *"does this verify right now?"*; it cannot place a signing event in time
relative to a compromise or rotation, so it is **ephemeral** evidence, defenceless against retrograde
attack. **Anchored** signatures keep tamper-evident records (KELs/TELs) that prove how a signing event
relates to key-state changes — enabling historical audit, survival across rotations, and retrograde
immunity. Anchoring is KERI's whole reason to exist. (`this.i` `@z5n3rp`, marked `++anchored`.)

### The two bundles

Two **feature bundles**, distinguished by the kind of evidence each deals in — degrees of
sophistication, deliberately *not* layers, and never L0/L1/L2 (`@vyv56d`; the numbering collides with
executive/faculty/worker and with core/record/workspace, and smuggles in a metaphor that misdescribes
all three). The dependency between them runs one way: `heti.anchored` may reuse `heti.ephemeral`,
never the reverse.

- **ephemeral evidence** — signatures *(the "easy" one)*
  Apply an Ed25519 key (bare, or rendered as a non-transferable AID) to a raw signing/verifying usage.
  v1's embodiment is the **KERI flavor of RFC 9421** — the signature base binds the AID (via a
  `Signify-Resource` header), a timestamp, and `@method`/`@path`, with a **CESR-qualified** signature,
  exactly the convention keria and signify-ts run. "Does this verify now?" — no KEL, no temporal
  reasoning. The signed `signify-timestamp` is a *self-asserted claim* (keria doesn't even check its
  freshness), which is precisely what makes the evidence ephemeral. The core is parameterized over **dialect**
  (KERI now; a vanilla-RFC-9421 dialect and a KERI↔non-KERI bridge later) and **context** (HTTP now;
  bare files later) — one dialect ships in v1, the seam keeps the second a swap not a rewrite
  (`@t6h3vz`).
  **Implemented in v1** as the `heti.ephemeral` package: `EphemeralKey` over keripy's `Signer`, and
  `sign_request`/`verify_request` thin-wrapping keripy's `keri.end.ending` (`@h4s6tz` — sign delegates
  to `siginput`; verify parses with `desiginput`/`designature` and mirrors `siginput`'s base assembly).
  Verify is gated to non-transferable AIDs, handing transferable ones to the anchored bundle (`@p3w5kq`), and every
  failure carries a Bakobo error code whose disposition is always final — `e.input.…f`, `e.feature.…f`,
  `e.proof.request.sig.f` — because the bundle is pure and nothing here is fixed by retrying (`@x2r7mv`,
  `@cohnne`). The **dialect** seam is proven by a
  second, verify-only `VanillaRfc9421Dialect` (`@s4v6kd`) — standard RFC 9421 + Ed25519, owning its
  own base builder (keripy's `ending` is the KERI flavor, nothing to wrap), conformance-pinned to RFC
  9421's Appendix B.2.6 vector. Its **KERI-lens bridge** (`@c3m5wp`) recovers a non-KERI party's key
  inline from `keyid` or from an authoritative caller key and renders it as a pseudonymous
  non-transferable AID; the JWKS-directory key model is I/O and stays outside the bundle. The separate
  **context** abstraction is still deferred (YAGNI, `@r5w4np`) until a non-HTTP context is concrete.

- **anchored evidence** — identity *(two halves)*
  The KEL/TEL apparatus that ties a signing event to key-state sequence. It splits (`@k7t2mq`):
  - **consume half** — replay anyone's KEL/TEL, place a signature in key-state time, check anchored
    ACDCs. **Keystore-free** (keripy's verify primitives need no secrets); needs no AID of your own.
    Boundary-enforced by a structural import test and preserved as a first-class-*able* posture
    (`@r5w4np`).
  - **produce half** — maintain *your own* KEL (incept/rotate, anchor events): a keystore + AID. This
    is the party runtime proper. The "core" (keystore + AID) wraps keripy's Habery/Hab.

Over both sit the **choreographies** — IPEX (issue as issuer, present-as-holder,
request-presentation-as-verifier) and the PAP responder. They get no package until the glossary's open
question is closed: whether they belong to heti at all, or to imbu (`@vyv56d`). This is where
**accountability under terms** enters: receiving **credential** (entitlement) ACDCs via IPEX makes you
a *counterparty* who can be held to account for how you use what was shared. By contrast,
**affidavit-style** ACDCs (public, non-repudiable assertions, no terms, no counterparty) are
inspectable by anyone through the anchored consume half — no IPEX, no AID required.

## 4. Verification & the watcher model

KEL replay is cheap after a cached head; the expensive thing is the **standing background I/O** —
keeping N identifiers' key states fresh and duplicity-monitored. The amortization target is a
subscription to maintained key state, which only pays off across **overlapping** identifier sets (the
org case).

A **watcher is a posture** toward anchored evidence, and only sometimes also a component in a
deployment: keripy takes the posture in-process whenever it fetches key state from several witnesses
and compares them, and that local resolver is the doctrine's *recommended default*. So heti relies on
a watcher long before it calls one, and the old rule — "evidence, never verdicts, or the watcher
becomes a trusted oracle" — is superseded (`@oiuds2`). What replaces it:

1. **Deference is bounded by the boundary a verdict crosses**, not by the verbosity of the answer.
   Same process, same pod, same cluster, one ops team's DMZ, a global service any client may call —
   only the far end is genuine trust centralization, and a verdict is unremarkable wherever co-opting
   the watcher implies the attacker already holds admin over its clients. The invariant that does hold
   absolutely: a verification path never acquires a *trust* dependency on an external service, because
   sources like these are **sources of data, never sources of authority**.
2. **heti always verifies, and a watcher amortizes fetching rather than judgment** (`@lg5q7y`). heti
   never returns a verdict it did not compute, and there is no defer mode to turn off: a key state
   notice carries no event — it is a doorbell whose stated purpose is to trigger downloading the
   events — and declining to replay materials you already hold saves only local hashing, since the
   expensive part is the standing I/O (`watcher@lpxjwd`). What heti wants from a watcher is therefore
   the event stream with controller signatures and witness receipts attached, not an answer.
3. **Poolable with a threshold.** The two failure modes are not symmetric. A false verdict
   (commission) cannot survive, because replay is universal rather than sampled. But *silence* about a
   rotation, revocation, or duplicity already seen (omission) is invisible to replay, since the
   materials handed over agree with themselves; only independent sources catch it — hence a watcher
   *set*, and per-source provenance carried as KERI's own signed **endorsement**, since an unsigned
   claim of who supplied what would let one adversary author a whole quorum (`@4ixjgb`). Omission is
   the residual detection is lagged and coverage-dependent for.

   With one qualification the design states rather than solves (`@3j4skx`): the security parameter is
   source **independence**, not source count. Three endpoints from one vendor, or three percolating
   from one upstream, are three sources and one observation; under a controller-partitioned witness set
   each answers fully and honestly and replay finds nothing wrong. KERI does not enforce independence
   and heti cannot see it, so `Agreement` reports a count that must never be read as an assurance
   level.

**v1: the in-process posture, behind the interface** (`@w3r5nk`) — realized as a `WitnessWatcher`
per witness, fetching over keripy's unauthenticated `GET /query?typ=kel&pre=` route (`@pskhoz`).
The posture is the *set*, not a component: pooling is what takes it. Keeping the fetch outside
keripy's signed-`qry` layer is what lets the consume half stay keystore-free as literally written,
and it means **v1 needs no hio bridge at all**. `bakobo/watcher` is a **sibling**
keripy consumer optimized for bulk standing verification, not a heti embedder (`watcher@vdw662`), so
the remote implementation of this interface is that service.

## 5. Caching — three freshness tiers (`@j5r4mt`)

- **Immutable** — schemas, past key events, keyed by SAID. Cache forever.
- **Slowly-changing** — current key state. Freshness = the watcher's poll cadence.
- **Volatile** — TEL revocation status. Needs an **explicit per-verify recency policy** — the tier
  that *silently accepts a revoked credential* if it goes stale, so freshness is a first-class part of
  the verify API, not a buried default.

## 6. Relationships & boundaries

- **imbu** — its `Agent` is built on the anchored bundle and consumes its consume half; imbu keeps
  **charter / controller / policy + constraints enforcement + the full-disclosure `Decision`** in
  its own layer. Hard rule: imbu's authority/Decision layer never leaks *down* into heti.
- **Licensing / open-loop** — the verify path must be OSS-inspectable (open-loop *requires* it).
  heti is OSS, peer to keripy (`@m4x7rc`), and imbu is to be donated alongside it under
  Apache-2.0; they stay separate because non-imbu consumers need heti without imbu's policy layer
  (`@q4m7tk`).
- **PAP** — prove-side only: a choreography responder (the PAP "Agent" role); the verify path never touches PAP
  (`@n3q7vx`).
- **keripy** — dependency (Bakobo fork). heti wraps its Habery/Hab, IPEX, TEL; a keripy `Hab` is one
  organ inside a party's core.
- **Built in its own repo from day one** — heti is developed in `bakobo/heti` (its own OSS repo,
  private for now), not incubated inside imbu, so it gets an independent devops framework immediately.

## 7. Terminology

- **home** = *positional* — where a party's material sits (a movable mount/label, never an identifier).
- **core** = the *animating essence / reanimation seed* — the passcode-encrypted keystore (keys + AID)
  the produce half maintains.
- **Three constitutive tiers** (criterion = imbu's sameness rule): **core/tier-1** (keystore, KEL,
  charter, controller — never shared), **record/tier-2** (Decision log, credentials, TEL, address
  book), **workspace/tier-3** (working memory, caches incl. the verification cache — the only tier
  allowed to be shared/remote; the watcher lives here).

## 8. Open questions for the careful-design pass

Now that the seam is settled, the hard design work is in the **anchored-verify** interface and the
**party** surfaces:

1. ~~**The anchored-consume return type — how evidence is *represented*.**~~ — **resolved**
   (`@nh3txp` as amended by `@4ixjgb`, `@3j4skx`, `@vky5rj`, `@tynop7`, `@axzxac`, `@wrhnq3`; see
   `docs/anchored-api.md`). One result type, and evidence is raw CESR carried as one endorsed,
   genus-pinned **segment per source**, so third-party re-verification stays exact per source and
   omission is a set difference over parts. Adjudicated by the adversarial panel in
   [`reviews/2026-08-06-anchored-contract/`](../reviews/2026-08-06-anchored-contract/), which is
   where the reasoning behind each amendment lives.
2. **Watcher interface** — lock it even though only the in-proc posture ships in v1 (the Agent-seam
   discipline): operation-shaped/async-safe results, a poolable watcher set with a per-call threshold,
   and materials rather than answers (`@lg5q7y`). Likely a wrapper over keripy's
   `keri.app.watching.Adjudicator`, re-scoped off its `Hab` to keep the consume half keystore-free.
3. **Revocation-freshness API** — the concrete per-verify recency policy for the volatile tier.
4. **Party construction / AID shape** — when a party is naked non-transferable + synchronous vs
   transferable + witnesses + mailbox for async IPEX; where the `imbu init` boundary cuts (produce-half
   keystore/AID vs charter/controller/policy in imbu).
5. **Seal-anchored verification** — `verify` resolves key state at a position the *caller* poses. The
   position a **seal** fixes is what makes an artifact's placement unforgeable, and that operation is
   absent rather than broken; it is how delegation approval and ACDC issuance get checked, so it
   arrives with the ACDC/TEL slice (`@vky5rj`, tick `2lpy`).
6. **Delegated AIDs in the consume half** — v1 refuses them outright (`@axzxac`), because every type
   in the contract is single-AID while keripy needs the delegator's KEL in hand. KERIA agent AIDs are
   delegated, so support is owed (tick `7oxg`), not declined.
7. ~~**Ephemeral dialect/context surface**~~ — **resolved & shipped** (`@h4s6tz`, `@p3w5kq`, `@x2r7mv`; see
   §3). v1 realizes the dialect seam over HTTP with **two** dialects — the KERI flavor and the
   verify-only vanilla RFC-9421 dialect + KERI-lens bridge (`@s4v6kd`, `@c3m5wp`). A non-HTTP context
   and a vanilla *producer* remain deferred future work.

## 9. The adversarial review, and what it left standing

The anchored-consume contract went to **`/keri-review-panel`** on 2026-08-06, before any
implementation existed — five personas (security, spec-precision, skeptic, governance, CESR/wire)
against four named claims, cross-checked against `bakobo/keripy` and the KERI spec. Everything is in
[`reviews/2026-08-06-anchored-contract/`](../reviews/2026-08-06-anchored-contract/).

**What held.** The core moves survived in KERI's own terms: verification as pure local replay of raw
CESR, the refusal to treat a KSN as a source of answers (`@lg5q7y`), and the absence of a policy seam
(`@3pszqp`), which drew no blocking finding at all.

**What did not.** Nearly every blocker landed on `Evidence` — an unsigned sidecar feeding a verdict
field, a shape that could not bind a source to an item, and an unpinned CESR genus. Two further
corrections were owed to what the design *claimed*: `verify` establishes historical key state rather
than retrograde immunity (`@vky5rj`), and `Agreement`'s count is not an assurance level (`@3j4skx`).
`@lg5q7y` also carried a miscitation of keripy, corrected in place.

**Still owed:** the produce half (`@3zoj`), the revocation-freshness API, the remote watcher
(`@w3r5nk`), and a code review of the two things a design panel cannot check — whether the pure and
session entry shapes stay behaviourally identical, and whether the hio bridge is as contained as
`@wklziv` claims.
