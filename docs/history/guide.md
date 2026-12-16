> This is a working paper from heti's development, kept for its history. It is not maintained, it may describe things that have since changed, and it cites the project's internal records freely. The current documentation starts at the [README](../../README.md).

# Using heti

If you are new to heti, start with the [tutorial](tutorial.md), which takes one credential from issue to revocation between three parties in Python, and keep [concepts](concepts.md) open beside it for the KERI and ACDC terms. This guide is the reference that follows.

A consumer's guide to heti as a library. For *why* it is shaped this way, read
[`design.md`](design.md); for the decisions themselves, [`this.i`](../this.i), which wins over both.

## Install

heti requires **Python 3.14+**, inherited from keripy (`@f3k7wq`), and depends on the Bakobo keripy
fork pinned to a commit (`@v7k2np`).

```sh
uv add git+https://github.com/keri-foundation/heti          # or add it to your pyproject
```

## What is here, and what is not

heti has two feature bundles, distinguished by the kind of evidence each deals in — never call them
layers or L0/L1/L2 (`@vyv56d`).

- **`heti.ephemeral`** — **shipped**. A bare Ed25519 key applied to a raw sign/verify usage. It answers exactly one question: *does this verify right now?* Most of this guide is about it.
- **`heti.anchored`** — **shipped**. KEL/TEL evidence: replay someone's key history, place a signature against the key state at a point in that history, verify anchored ACDCs. It has two halves: `heti.anchored.consume` verifies and holds no keys, and `heti.anchored.produce` maintains your own identifiers in a lockbox. [Verifying a transferable AID](#verifying-a-transferable-aid) below covers the consume half. The contract for both is in [`anchored-api.md`](anchored-api.md).

The version is 0.0.0 and the polished public surface is still gated on the first real external
consumer (`@r5w4np`), so names can still move. Pin a commit.

## Your lockbox, its backup, and its recovery code

A lockbox is one home directory for one party, opened with one passcode. heti generates the
passcode, because a passcode is a secret nobody chose: `new_passcode()` in the library, and
`create <path>` in the terminal shows one and asks you to type it back. It is 21 base64
characters, the format keripy reads and `kli passcode generate` makes, so keep it in a password
manager (`@58jdqk6c`). The lockbox holds the private keys
and key histories of your identifiers, plus your contacts, schemas and credentials. The library
opens and closes that home for you; the terminal's `create <path>` and `open <path>` commands use
the same lockbox (`@3qsuwul8`).

The passcode encrypts secret values in the store, including private keys. It does not hide the
correlation map on disk: identifiers, aliases and contacts remain visible to someone who can read
the home directory. Treat the home as sensitive. A backup is an encrypted archive because an
ordinary copy would expose that map even if its private keys stayed encrypted (`@0sp4ygs0`).

At the terminal, `create` generates a recovery code and shows it once. A library caller generates
one with `heti.anchored.produce.new_recovery_code()` and supplies it as `recovery=` to
`Lockbox.create`, then takes responsibility for showing it to the person. An identifier
announces which private key may authorize its next rotation before that rotation happens. heti
keeps that next key sealed under the recovery code so a thief with only the lockbox and passcode
cannot rotate first (`@7eg285mu`). You need the code to mint, rotate or abandon an identifier;
signing and issuing still use the passcode alone. heti never stores the code, although an open
lockbox or terminal session may hold it in memory until it closes. Write the code on paper and
keep it apart from the lockbox and every backup. If you lose it, none of that lockbox's
identifiers can rotate or be abandoned again, even though their current keys can still sign.

Use `backup <archive>` in the terminal, or `Lockbox.back_up(path=..., passcode=...,
archive=...)` in the library, while the lockbox is closed. The archive contains the entire home
as it stood then: keys, key histories, contacts, schemas, credentials, configuration and sealed
next keys. It does not contain the recovery code. The archive is encrypted, and its secret
defaults to the lockbox passcode; `--secret` in the terminal or `secret=` in the library lets
you use another, in the same format, made with `new_passcode()`. Keep the archive and the recovery code apart (`@0sp4ygs0`, `@7eg285mu`).

Use `restore <archive> <path>` in the terminal, or `Lockbox.restore(archive=..., path=...,
secret=...)` in the library. The restored home contains what the archive held, including its
sealed next keys, and opens with the original lockbox passcode. Restore also returns a
re-resolution report: contacts and witness addresses may have changed since the backup, so
refresh or resolve those entries before relying on them. A restored lockbox still needs its
recovery code to mint, rotate or abandon (`@0sp4ygs0`).

A backup made before a rotation cannot sign after that rotation: it lacks the key that became
current. Recovering signing ability from such an old archive is not built. Unattended rotation
is impossible by design because it needs the recovery code. A lockbox made before recovery codes
must first be given one with the terminal's `recovery` command or `Lockbox.set_recovery`, then
each existing identifier must be rotated once to replace its derivable next key with a sealed
random one. Until that rotation, the identifier is reported as not split (`@7eg285mu`).

### How large a lockbox may grow

A lockbox is three LMDB stores, and LMDB fixes each store's largest size, its map, when the store opens. heti maps every store a lockbox or a KERI 1.x holder opens at 16 GiB, about a million credentials per issuer at the 4.2 KB each that keri-bench measured, with almost four times headroom; keripy's own 100 MiB held 24,681 (`@023sxlw5`). On Linux and macOS a map is reserved address space, not disk, so a store's file grows only as it is used. Windows preallocates the file at the full map size. Set `HETI_LMDB_MAP_SIZE` to a byte count to choose another size for every store the process opens; a value that is not a positive whole number refuses with `e.self.config.store.map-size.f` before anything opens.

A store that fills refuses the write with `e.self.resource.store.full.f`, and every later write fails the same way, so retrying does not help. The remedy belongs to the operator: set `HETI_LMDB_MAP_SIZE` larger and restart. LMDB keeps the larger map when the store reopens, so nothing needs to be copied. Any other failure inside a store is `e.self.unknown.store.f`; check the disk, and keep the store's files before changing anything.

## Signing an HTTP request

The v1 embodiment is the **KERI flavor of RFC 9421** — the signature base binds the AID through a
`Signify-Resource` header, a timestamp, and `@method`/`@path`, with a CESR-qualified signature. It is
the convention keria and signify-ts already run, so a heti-signed request is one those verify.

```python
from heti.ephemeral import EphemeralKey, sign_request

key = EphemeralKey.generate()             # a bare Ed25519 key == a non-transferable AID
headers = sign_request(key=key, method="POST", path="/things")
#   → {"Signify-Resource", "Signify-Timestamp", "Signature-Input", "Signature"}
```

Send those four headers alongside your request. `sign_request` also takes `headers=` (values your
signature should cover), `fields=` (which components to sign, in your own order) and `timestamp=`
(otherwise now).

Keys are cheap and reproducible:

```python
key = EphemeralKey.from_seed(seed)        # 32 raw Ed25519 seed bytes → the same AID every time
key.aid                                   # 'B…' — the non-transferable AID, which *is* the verkey
key.sign(b"arbitrary bytes")              # CESR-qualified signature as qb64 bytes ('0B…')
```

Nothing keripy-typed crosses heti's boundary: `sign` hands back `bytes`, not a `Cigar` (`@nh3txp`).

## Verifying one

```python
from heti.ephemeral import verify_request

verdict = verify_request(method="POST", path="/things", headers=request_headers)
verdict.aid                               # the non-transferable AID that signed
verdict.covered                           # the components the signature actually covers, in wire order
```

A returned value means it verified. There is no `ok` flag and no `None` for "didn't verify" — every
failure raises. Two things the verdict deliberately does *not* carry:

- **No timestamp.** The signed `Signify-Timestamp` is self-asserted and heti does not check its
  freshness — keria doesn't either — so returning it would imply an endorsement heti declined to earn
  (`@nh3txp`, `@p3w5kq`). Read it off the headers yourself if you want it, knowing what it is.
- **No verdict on the signer's authority.** heti verifies evidentiary integrity and stops. Whether
  *this* AID may do *that* thing is validation, a different verb with a different owner (`@3pszqp`).

Every signature must cover `signify-resource`, `@method`, `@path` and `signify-timestamp`
(`REQUIRED_FIELDS`), on both the ephemeral and the anchored path; one that leaves any out is refused
as `e.rule.coverage.f` even though it may verify, because it would replay to any method or route
(`@6he8xqk8`). `sign_request` refuses a `fields` list below that floor as `e.rule.coverage.sign.f`.
Past the floor, check `covered` if it matters to you: the dialect cannot cover the query, the host or
the body unless you add a header for it, and a signature that covers nothing else you care about is a
valid signature over the wrong thing.

## Errors

Every failure is a `BakoboError` carrying a stable error code, whose grammar is described below, and you branch on the code rather than on the prose.

The class comes from [`bakobo/errors`](https://github.com/bakobo/errors) and is shared across every
Bakobo library, so in a process that uses more than one, `except BakoboError` catches all of them.
That is deliberate — the code is what identifies a failure, and `matches()` is how you narrow.

```python
from heti.errors import BakoboError

try:
    verify_request(method="POST", path="/things", headers=request_headers)
except BakoboError as err:
    err.code                        # e.g. 'e.proof.request.sig.f'
    err.matches("e.input.")         # prefix: the request was unusable, whatever the leaf
    err.matches("e.*.r")            # glob: is this worth retrying?
    err.retryable                   # always False in this bundle — it is pure, so nothing retries
    err.title, err.detail, err.hint
```

A code reads `<sorter>.<descriptor>[.<sub>…].<disposition>`, growing more specific left to right, so a
handler written against a prefix keeps working when new leaves are minted under it. The three groups
here:

| prefix | meaning |
|---|---|
| `e.input.` | the request was unusable — a header missing, unparseable, or malformed |
| `e.feature.unsupported.` | heti understood you and declines: an unsupported component, algorithm, or AID kind |
| `e.proof.` | the cryptography failed — `e.proof.request.sig.f` is a signature that does not verify |

Every ephemeral code ends in `.f`, meaning **final**: this bundle does no I/O, so no failure here is
ever fixed by retrying, and saying otherwise would be a lie (`@x2r7mv`).

One failure is deliberately *not* a `BakoboError`: passing heti a key of the wrong shape raises
`ValueError`. That is a contract violation by you, the calling programmer, caught before any request
material is read, so it never crosses a wire and gets no wire-facing code (`@cohnne`).

## Transferable AIDs are refused, not guessed at

`verify_request` accepts only **non-transferable** AIDs (`B…`), whose verifying key is recoverable
from the AID string itself with no key history. A transferable AID (`D…`) raises
`e.feature.unsupported.aid.trans.f`.

That refusal is the point. A transferable AID's current key can only be established by replaying its KEL, so "verifying now" against whatever key the AID string encodes would be an ephemeral check wearing anchored clothing — exactly the retrograde-defenceless confusion the bundle split exists to prevent (`@p3w5kq`, `@z5n3rp`). That error is your handoff to the anchored bundle, which the next section covers.

## Verifying a transferable AID

`heti.anchored.consume` holds no keys and accepts nobody's answer: it fetches an identifier's key history from sources you name, replays it locally, and judges the signature against the key state the replay established. Fetching and judging are separate calls, so a third party holding the same bytes can repeat the replay and the signature check exactly. It cannot repeat the agreement between sources: a source counts toward a threshold only when heti observed the delivery itself or the segment carries an endorsement, and first-hand attribution does not survive being forwarded (see [anchored-api.md](anchored-api.md)). A recipient that needs agreement establishes it with its own `gather`.

```python
from heti.anchored.consume import WitnessWatcher, gather, resolve_key_state, verify, verify_request

watchers = [WitnessWatcher(aid=witness_aid, url=witness_url) for witness_aid, witness_url in witnesses]
evidence = await gather(aid=signer, watchers=watchers)    # the only I/O, so the only async call

verdict = verify_request(method="POST", path="/things", headers=request_headers,
                         evidence=evidence, threshold=2)
verdict = verify(aid=signer, data=payload, signature=signature, evidence=evidence, threshold=2)
verdict = resolve_key_state(aid=signer, evidence=evidence, as_of=3)    # key state only, no signature
```

A `WitnessWatcher` asks one witness over plain HTTP for one identifier's key history; `url` is the witness's base URL, e.g. `http://witness.example:5631`. For `verify_request` the signer is the AID in the request's `Signify-Resource` header, so read it from there before you gather. `verify` takes a CESR-qualified indexed signature as `bytes` or `str`, or a sequence of them for a multi-key identifier, and succeeds only when the identifier's own signing threshold is met. `verify_request` has the same name and nearly the same signature as the ephemeral one on purpose: it is the call the ephemeral bundle refuses to make.

If you would rather not gather by hand, `Verifier(watchers=watchers)` offers the same three verbs as `async` methods that gather first — `await verifier.verify_request(method=..., path=..., headers=...)` reads the signer from the headers itself. It serializes replay under its own lock, which is the thread-safety promise in [Threads](#threads). By default it reuses nothing; `max_age=` (seconds) lets it reuse a recent gather for the same AID.

`gather` treats a source that fails, times out (`timeout=`, default 10 seconds) or sends more than 32 MiB for one key history as silent rather than fatal. The oversize answer is refused as `e.input.range.kel.f` inside the watcher, and `gather` records it as silence like any other failure. Who stayed silent travels on the evidence as `evidence.silent` and into the verdict, because silence is the only sign of omission — a source that withholds a rotation hands over bytes that are perfectly consistent. Only when nobody answers does `gather` raise, with `e.env.watcher.timeout.r`.

`threshold` is how many sources must independently reach the same key state before heti reports it. A source counts once, however many segments it supplied, and only when something establishes who supplied it; a `WitnessWatcher` fetch always does, because heti observed the delivery itself. Too few raises `e.state.pending.agreement.r`. The threshold defaults to none required, because the pure functions also serve a caller replaying bytes it already holds, with no sources to count; if you gathered, pass one. It never decides which key state is current: the highest state the evidence validly establishes wins, and sources that lag behind it do not outvote a valid rotation. Two conflicting versions of one event, in the identifier's KEL or any delegator's, raise `e.state.conflict.duplicity.f` regardless of threshold (a lawful recovery rotation is reconciled, not reported), and that error carries an `agreement` naming which sources supplied the conflict. heti cannot tell whether your sources are independent — three endpoints run by one operator are three sources and one observation — so that judgement stays yours.

`as_of` addresses a point in the identifier's own history: an `int` is a sequence number, a `str` is an event SAID, and the default `None` means the latest event in the evidence, which is not the same as now. A datetime, or a string that parses as one, raises `e.feature.unsupported.addressing.time.f`, because a KEL cannot map a wall-clock instant to a position without trusting somebody's clock. A point the evidence does not reach raises `e.state.missing.kel.r`. The verdict then says the signature verifies under the keys authoritative at that point; it never says the signed thing dates from there.

The verdict is an `AnchoredVerdict`. `key_state` is the `KeyState` the check ran against — `sn`, `said`, `keys`, `threshold`, `next_keys`, `witnesses`, `delegator` and the rest, with `abandoned` true when the controller rotated to an empty next-key list. `agreement` records the `threshold` applied and which sources `agreed`, lagged or stayed `silent`. `delegation` lists the delegators' key states, immediate delegator first, and is empty for a root AID; evidence that establishes a delegated AID's own events but not its delegator's raises `e.state.missing.kel.r` naming the delegator. `covered` is filled by `verify_request` only. As with the ephemeral verdict, a returned value means it verified, and nothing in it is a judgement about the signer's authority.

The anchored codes use both dispositions. Those ending `.r` — a missing KEL, events still waiting on witnesses or escrow, too little agreement, silent sources — can clear with more evidence or more time, so retry by gathering again; those ending `.f` cannot. A non-transferable AID raises `e.feature.unsupported.aid.nontrans.f`, the mirror of the ephemeral refusal, because it has no key history to replay; verify it with `heti.ephemeral`. [`anchored-api.md`](anchored-api.md) sections 2.2, 2.3 and 4 give the full contract and error table.

Credentials are verified by the produce half, which needs a lockbox: `await lockbox.verify_acdc(acdc=..., tel=..., recency=...)` on a `heti.anchored.produce.Lockbox` gathers the issuer's KEL for itself and returns an `AcdcVerdict`. `recency` (seconds) is required and has no default, because only your policy knows how old an observation of the issuer may be. The issuer must already be a contact, added with `await lockbox.add_other(oobi=...)`, or it raises `e.state.missing.kel.r`; the schema must already be known to the lockbox, through `learn_schema` or `resolve_schema`, or it raises `e.state.missing.schema.f`. Section 2.5 of [`anchored-api.md`](anchored-api.md) describes that surface. If you have never written a credential schema, [`examples/schemas/`](examples/schemas/README.md) has a minimal one to copy and walks it from the file to its SAID, into a lockbox, and through a first issued credential.

## Testing your own verification paths

`heti.testing` is the kit heti's own suite tests its verifier with, and it is public API on the same terms as the rest (`@4zqk7d`). Use it to test what your code does with a forked log, a forged receipt or a withheld rotation, rather than writing those fixtures yourself.

A `Baseline` is a recipe for a valid, witnessed key event log that keripy itself builds, so the valid material is never a second implementation that could share a bug with the verifier it tests. Every adversarial fixture is that baseline with one named deviation applied:

```python
from heti.anchored.consume import resolve_key_state
from heti.testing import Baseline
from heti.testing.mutations import drop_receipts, truncate

kel = Baseline.inception(witnesses=3, tally=2).interact().rotate()

resolve_key_state(aid=kel.aid, evidence=kel.evidence())        # verifies, at sn 2
short = kel.mutate(truncate())                                   # valid, just shorter
resolve_key_state(aid=kel.aid, evidence=short.evidence())        # verifies, at sn 0
resolve_key_state(aid=kel.aid, evidence=kel.mutate(drop_receipts()).evidence())
#   → raises PENDING_WITNESS: under-witnessed, and retryable
```

`mutate` leaves the baseline untouched, so one module-scoped baseline serves every test. `evidence(sources=...)` presents the same replay as several sources, and `forked_with(other)` presents both branches of a fork as one source would. The deviations come in two kinds. Some apply while the log is built: `drop_receipts`, `resign_event`, `break_prior_digest`, `reorder`, `receipt_over`, `receipt_from_stranger` and `drop_event`. Others apply to the finished replay: `truncate`, `desync`, `strip_genus`, `unknown_genus` and `regenus`. Each docstring says what it breaks. `FakeWatcher` is a scripted watcher for `Verifier` tests, which can answer, stay silent or hang.

## Verifying parties who don't speak KERI

A second dialect verifies standard **RFC 9421 + Ed25519** — no CESR, no Signify headers — and presents
the signer through a KERI lens (`@s4v6kd`, `@c3m5wp`).

```python
from heti.ephemeral import VanillaRfc9421Dialect

verdict = VanillaRfc9421Dialect().verify(method="POST", path="/foo?page=2", headers=request_headers,
                                          body=request_body, max_age=300,
                                          authorities={"api.example.com"})
verdict.aid                               # a pseudonymous non-transferable AID
```

`max_age` and `authorities` are required and have no default, because each is a policy only your service knows (`@5gs7jyj9`). `max_age` is how many seconds old a signature may be, or `None` to decline the check; a signer's own `expires` is enforced either way. `authorities` is the collection of `@authority` values your service answers to, or `None` to decline the check; a signature covering any other authority is refused, so a request signed for one service cannot be replayed to another. Two optional arguments pass to fiki unchanged: `now` pins the clock, and `minimum` replaces fiki's default floor of covered components (`None` opts out).

Pass `path` exactly as the request carried it, query string included. The dialect splits it into the RFC 9421 `@path` and `@query` components, so a signature that covers `@query` fails to verify if you strip the query first — and covering the query is the main reason to use this dialect.

Pass `body` (the raw request body, as `bytes`) whenever the request has one. When the signature covers `content-digest`, the dialect recomputes the digest over the body you pass; a body that does not match raises `e.proof.request.digest.f`, and so does leaving `body` out, since a covered digest with nothing to check it against is refused rather than skipped. The reverse gap is yours to close: a signature that does not cover `content-digest` protects no body at all, so check `verdict.covered` for it when the body matters. The authority comes from the `Host` header, as RFC 9421 prescribes for HTTP/1.1, unless `path` is an absolute-form target (`https://api.example.com/foo`), in which case it comes from the target. heti never guesses a scheme; if you know the one you served on, pass the absolute-form target and the default-port rule applies.

The verifying key is recovered two ways, both pure:

- **inline** — the `keyid` carries the raw Ed25519 public key (base64url, the JWK `x` / RFC 8037
  form), which heti renders as a non-transferable AID;
- **caller-supplied** — pass `expected_key=<raw 32 bytes>`, authoritative when present, for the
  preregistration case.

The dominant real-world pattern — `keyid` as a JWK thumbprint resolved from a JWKS directory — is a
network fetch, so it lives outside this bundle by construction. And an inline-key identity is
*pseudonymous*: it names a key, not a party. Binding it to anyone is the anchored bundle's job.

## Both dialects are one protocol

```python
from heti.ephemeral import Dialect, KeriRfc9421Dialect, VanillaRfc9421Dialect

isinstance(KeriRfc9421Dialect(), Dialect)       # True
isinstance(VanillaRfc9421Dialect(), Dialect)    # True
```

`verify_request` is the module-level convenience that binds the KERI dialect, nothing more. Signing is
a dialect-specific extension rather than part of the shared protocol — only the KERI dialect signs
today.

## Threads

Every public entry is safe to call from any thread (`@vpttan`). The pure functions share nothing —
each verification replays into its own memory-mapped scratch environment — and anything that holds
state across calls serializes its own critical section rather than asking you to read a docstring
first.

The reason it is a promise rather than a caveat: keripy's `Kevery.kevers` *is* its database's
key-state map, so two verifications sharing one database silently observe each other's half-built
state. Measured, that returns a **stale sequence number and raises nothing**, which is a signature
verifying under a key that has since been rotated away — the exact failure the anchored bundle
exists to prevent. A wrong verdict is not an acceptable price for throughput.

What that costs you: a session serializes verification, so concurrency within one session does not
scale with threads. Use more sessions, or more processes.

## Conventions you can rely on

1. **Keyword-only, everywhere.** No positional arguments in the public surface at all.
2. **Raising, not statuses.** A returned value means it verified.
3. **A protocol plus implementations, plus module-level conveniences** binding the default one.
4. **Plain data crosses the boundary** — `str`, `bytes`, `dict`, `tuple`, frozen dataclasses.
5. **Sync, because pure.** Nothing in the ephemeral bundle does I/O, so nothing in it is `async`. In the anchored bundle the calls that fetch — `gather`, a watcher's `key_state`, and the `Verifier` methods that gather first — are `async`, and the pure functions that judge evidence stay synchronous (`@y3f6nk`).
