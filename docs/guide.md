# Using heti

A consumer's guide to heti as a library. For *why* it is shaped this way, read
[`design.md`](design.md); for the decisions themselves, [`this.i`](../this.i), which wins over both.

## Install

heti requires **Python 3.14+**, inherited from keripy (`@f3k7wq`), and depends on the Bakobo keripy
fork pinned to a commit (`@v7k2np`).

```sh
uv add git+https://github.com/bakobo/heti          # or add it to your pyproject
```

## What is here, and what is not

heti has two feature bundles, distinguished by the kind of evidence each deals in — never call them
layers or L0/L1/L2 (`@vyv56d`).

- **`heti.ephemeral`** — **shipped**, and the subject of this guide. A bare Ed25519 key applied to a
  raw sign/verify usage. It answers exactly one question: *does this verify right now?*
- **`heti.anchored`** — **designed, not built**. KEL/TEL evidence: replay someone's key history, place
  a signature against the key state at a point in that history, verify anchored ACDCs. The contract is
  in [`anchored-api.md`](anchored-api.md), adjudicated in
  [`../reviews/2026-08-06-anchored-contract/`](../reviews/2026-08-06-anchored-contract/).

The version is 0.0.0 and the polished public surface is still gated on the first real external
consumer (`@r5w4np`), so names can still move. Pin a commit.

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

Check `covered` if it matters to you. A signature that covers nothing you care about is a valid
signature over the wrong thing.

## Errors

Every failure is a `BakoboError` carrying a stable
[Bakobo error code](https://github.com/bakobo/dev/blob/main/standards/error-codes.md), and you branch
on the code rather than on the prose.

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

That refusal is the point. A transferable AID's current key can only be established by replaying its
KEL, so "verifying now" against whatever key the AID string encodes would be an ephemeral check
wearing anchored clothing — exactly the retrograde-defenceless confusion the bundle split exists to
prevent (`@p3w5kq`, `@z5n3rp`). When the anchored bundle lands, that error is your handoff.

## Verifying parties who don't speak KERI

A second dialect verifies standard **RFC 9421 + Ed25519** — no CESR, no Signify headers — and presents
the signer through a KERI lens (`@s4v6kd`, `@c3m5wp`).

```python
from heti.ephemeral import VanillaRfc9421Dialect

verdict = VanillaRfc9421Dialect().verify(method="POST", path="/foo", headers=request_headers)
verdict.aid                               # a pseudonymous non-transferable AID
```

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
5. **Sync, because pure.** Nothing in this bundle does I/O, so nothing here is `async`. That changes
   when the anchored bundle's `gather` arrives (`@y3f6nk`).
