# API surfaces — the ephemeral bundle as it stands, and the anchored one proposed

*Working document, uncommitted, for the speculative interview (`dev/methodology.md` §5 step 1). Names
here are **proposals**; the decisions they rest on are in `this.i` (`@lg5q7y`, `@oiuds2`, `@y3f6nk`,
`@r5w4np`, `@j5r4mt`).*

## 1. What ships today (`heti.ephemeral`)

```python
class EphemeralKey:
    @classmethod
    def generate(cls) -> EphemeralKey: ...
    @classmethod
    def from_seed(cls, seed: bytes) -> EphemeralKey: ...
    @property
    def aid(self) -> str: ...                       # the non-transferable AID == the verkey
    def sign(self, ser: bytes) -> Cigar: ...

@dataclass(frozen=True)
class EphemeralVerdict:                             # renamed from VerifyResult (@nh3txp)
    aid: str
    covered: tuple[str, ...]
    # no timestamp: the caller supplied the headers it came from, and heti deliberately
    # does not check it, so returning it only implied an endorsement (@nh3txp, @p3w5kq)

@runtime_checkable
class Dialect(Protocol):
    def verify(self, *, method: str, path: str, headers) -> VerifyResult: ...

class KeriRfc9421Dialect:
    def sign(self, *, key, method, path, headers=None, fields=None, timestamp=None) -> dict: ...
    def verify(self, *, method, path, headers) -> VerifyResult: ...

class VanillaRfc9421Dialect:
    def verify(self, *, method, path, headers, expected_key=None) -> VerifyResult: ...

def sign_request(*, key, method, path, headers=None, fields=None, timestamp=None) -> dict: ...
def verify_request(*, method, path, headers) -> VerifyResult: ...
```

Five conventions the anchored bundle should inherit, because they are already consistent here:

1. **Keyword-only, everywhere.** No positional arguments in the public surface at all.
2. **Raising, not statuses.** A returned value means it verified. Every failure is a `HetiError`
   carrying a code; there is no `ok: bool` anywhere, and no `None` for "did not verify".
3. **A protocol plus implementations, plus module-level conveniences** that bind the default
   implementation. `verify_request` is `_DEFAULT_DIALECT.verify`, nothing more.
4. **Plain data crosses the boundary** — `str`, `bytes`, `dict`, `tuple`, frozen dataclasses. The one
   keripy type that escapes is `Cigar` from `EphemeralKey.sign`, which is arguably a leak already.
5. **Sync, because pure.** Nothing here does I/O, so nothing here is `async`.

### Two names to fix before the second bundle exists

Both settled in `@nh3txp`:

- `VerifyResult` → `EphemeralVerdict`, beside `AnchoredVerdict`, on the vocabulary `@lg5q7y` settled.
- `EphemeralKey.sign` returns qb64 `bytes`, keeping `Cigar` internal, so no keripy type crosses the
  boundary.

And one thing heti will **not** grow: `validate` — verification plus business logic, such as whether an
issuer is acceptable — is a different verb with a different owner, and heti holds no policy seam at all
(`@3pszqp`). Consumers compose it themselves and raise from `e.party.*`.

## 2. The anchored bundle proposed (`heti.anchored`)

Two sub-packages, because the halves have different needs and `@r5w4np` requires the consume half stay
keystore-free: `heti.anchored.consume` and `heti.anchored.produce`. That needs a **second** structural
import test (consume must not import produce), beside the existing one and the still-owed no-hio-leak
test from `@y3f6nk`.

### 2.1 Evidence, and where each piece came from

```python
@dataclass(frozen=True)
class Source:
    """Which source supplied an item, and how current that source claimed to be."""
    aid: str                     # the watcher or witness it came from
    fn: int                      # keripy's first-seen ordinal
    observed_at: str             # ISO-8601, as reported — self-asserted, not checked

@dataclass(frozen=True)
class Evidence:
    """Materials sufficient to establish key state locally, with per-item provenance.

    `stream` is CESR: key events with the controller's signatures and the witnesses' receipts
    attached — the object a KSN only points at (`@lg5q7y`). `provenance` is what makes omission
    detectable across a watcher set (`watcher@bv2wr4`); it is metadata about delivery, never
    authority.
    """
    stream: bytes
    provenance: tuple[Source, ...]
```

Representation choice this settles (open question 1's remainder): evidence is **CESR bytes plus a
provenance sidecar**, not a structured proof set of parsed events. Raw CESR keeps the third-party
re-verification property exact — the bytes are what any KERI implementation already consumes — and the
sidecar carries what CESR cannot say, namely who handed it over and how current they claimed to be.

### 2.2 The consume half

```python
@dataclass(frozen=True)
class KeyState:
    aid: str
    sn: int
    said: str                        # digest of the latest event
    keys: tuple[str, ...]
    threshold: str                   # signing threshold (sith, possibly fractional)
    witnesses: tuple[str, ...]
    witness_threshold: int
    established_at: str              # SAID of the latest establishment event

@dataclass(frozen=True)
class Agreement:
    """How the sources compared. `silent` is the omission tell (`@oiuds2`)."""
    threshold: int
    agreed: tuple[str, ...]
    lagging: tuple[str, ...]
    duplicitous: tuple[str, ...]
    silent: tuple[str, ...]          # asked, did not answer

@dataclass(frozen=True)
class AnchoredVerdict:
    aid: str
    key_state: KeyState              # the state the signature was valid under
    evidence: Evidence               # what the verdict was computed from
    agreement: Agreement
    covered: tuple[str, ...] = ()    # request components, empty when not verifying a request

# Pure and synchronous — the only verification path there is (`@lg5q7y`: no defer mode).
# The verb is `verify`; the object is named only where a context binds it (`@wklziv`).
def verify(*, aid, data, signature, evidence, as_of=None, threshold=None) -> AnchoredVerdict: ...
def verify_request(*, method, path, headers, evidence, as_of=None, threshold=None) -> AnchoredVerdict: ...
def resolve_key_state(*, aid, evidence, as_of=None, threshold=None) -> AnchoredVerdict: ...

# The session a normal caller touches: holds the watcher set and the tiered cache (`@wklziv`).
class Verifier:
    def __init__(self, *, watchers, cache=None) -> None: ...
    async def verify(self, *, aid, data, signature, as_of=None) -> AnchoredVerdict: ...
    async def verify_request(self, *, method, path, headers, as_of=None) -> AnchoredVerdict: ...
    async def resolve_key_state(self, *, aid, as_of=None) -> AnchoredVerdict: ...
    async def gather(self, *, aid, max_age=None) -> Evidence: ...

# The only I/O, and so the only `async` (`@y3f6nk`) — and the only thing needing the hio bridge.
async def gather(*, aid, watchers, threshold=None, max_age=None) -> Evidence: ...
```

`verify_request` is deliberately the same name and nearly the same signature as the ephemeral one: it
is the call the ephemeral bundle *refuses* when the signer is transferable
(`e.feature.unsupported.trans-aid.f`, `@p3w5kq`), so the handoff should read as one.

The `covered` default on `AnchoredVerdict` is a wart — `resolve_key_state` has no covered components.
The alternative is two result types, which costs more than the wart does.

#### `as_of` — the parameter only anchored evidence can offer

Ephemeral evidence can answer exactly one question, "does this verify right now?" Anchored evidence can
answer "was this authoritative *then*", which is what retrograde immunity means and the reason the
bundle exists (`@z5n3rp`). So both verify calls take `as_of`, addressing a point in the KEL's own
history:

```python
as_of: int | str | None = None      # int = sequence number; str = event SAID; None = now
```

`None` meaning *now* is the fail-closed default, not merely the convenient one. A request carries a
self-asserted signing timestamp, so defaulting to the moment the request claims would make heti trust
an attacker's own clock: a signature made with a key that has since been rotated away would verify
against the key state the attacker nominated. Defaulting to now rejects it, and auditing an old
artifact — where accepting a past key state is the whole intent — becomes an explicit, visible
argument.

Asking as of a point the evidence does not reach raises `e.state.missing.kel.r`: retryable, because
gathering more evidence is exactly the remedy.

**Time-addressed queries are refused, not omitted.** A wall-clock `as_of` cannot be answered from a KEL
alone — it requires mapping an instant to a KEL location through *somebody's* asserted timestamps: the
controller's own `dt` in the event, which a malicious controller writes, or a witness's or watcher's
first-seen datetime, which is locally observed and not global truth. Accepting a bare `datetime` would
smuggle in a silent choice of whose clock to believe, the same failure mode the required `recency`
keyword exists to prevent (§3). So the two cryptographic forms ship, and a `datetime` raises
`e.feature.unsupported.time-addressing.f` — an explicit refusal that names the missing capability rather
than a `TypeError` — until a real caller needs it and can say whose clock they mean. The same YAGNI this
repo already applied to the non-HTTP context and the vanilla producer.

### 2.3 The watcher port

```python
class Watcher(Protocol):
    """A source of materials, never of answers (`@lg5q7y`)."""
    async def key_state(self, *, aid: str) -> Evidence: ...

class InProcessWatcher:
    """keripy's own posture: query the witnesses, compare with `diffState`.

    Wraps `keri.app.watching` but re-scoped off its `Hab` — `Adjudicator` reads watcher
    registrations keyed by the caller's own AID, which the keystore-free posture cannot supply.
    """
    def __init__(self, *, witnesses: tuple[str, ...], db=None) -> None: ...

class RemoteWatcher:
    """Client for the `bakobo/watcher` service. Phase 2 (`@w3r5nk`)."""
```

### 2.4 The produce half — sketch only

Deliberately thin: `@3zoj` (party construction and AID shape) is genuinely undecided, and nothing
forces it until we build here.

```python
class Party:                                     # wraps keripy Habery/Hab; holds the keystore
    @classmethod
    async def incept(cls, *, store, alias, witnesses, threshold) -> Party: ...
    @property
    def aid(self) -> str: ...
    async def rotate(self, *, keys=None) -> KeyState: ...
    async def anchor(self, *, seal) -> KeyState: ...
    def sign(self, ser: bytes) -> bytes: ...     # pure, so sync
```

## 3. Freshness (`@j5r4mt`)

- Immutable and slowly-changing tiers: `max_age` on `gather`, optional, defaulting to the watcher's
  own poll cadence.
- Volatile tier (TEL revocation): `recency` is a **required** keyword on any call that consults
  revocation status — no default at all, because a default is exactly how a stale "not revoked"
  gets accepted silently. That call arrives with credential verification, not in the first slice.

## 4. Error codes the anchored bundle adds

All from the closed first-descriptor set in `dev/standards/error-codes.md`. These are the bundle's
first `.r` codes — everything ephemeral is `.f` because it is pure (`@x2r7mv`).

| Code | Obstacle |
|---|---|
| `e.input.missing.evidence.f` | Asked to verify with no materials at all. |
| `e.input.format.evidence.f` | The CESR stream is malformed — decidable without any lookup. |
| `e.proof.event-sig.f` | A key event's controller signature does not verify. |
| `e.proof.receipt-sig.f` | A witness receipt does not verify. |
| `e.proof.request-sig.f` | The request signature does not verify — **the same code the ephemeral bundle already raises**, since codes classify by meaning and not by origin. |
| `e.state.conflict.duplicity.f` | Two valid, conflicting versions of an event at one sequence number. |
| `e.state.missing.kel.r` | No evidence for this AID yet; fetching may fix it. |
| `e.state.pending.escrow.r` | Out-of-order events awaiting a predecessor. |
| `e.state.pending.agreement.r` | The source threshold is not met *yet*. |
| `e.env.watcher-timeout.r` | A watcher did not answer. |
| `e.feature.unsupported.time-addressing.f` | `as_of` was given a wall-clock instant; only sequence numbers and event SAIDs are answerable from evidence alone. |

`e.proof.request-sig.f` is a structural finding, not just a table row: it already lives in
`heti.ephemeral.errors`, and the anchored bundle must raise the identical code for the identical
obstacle. The one-way boundary permits `heti.anchored` to import it from `heti.ephemeral`, which is the
cheap answer; the alternative — a shared registry — cannot go in `heti.errors`, which `@cohnne` keeps
free of anything heti-specific so it can be lifted to `bakobo.errors` wholesale.

## 5. What this surface implies for the async story

Only `gather` and the produce operations are `async`. `verify_request` and `resolve_key_state` are
sync, which looks like a deviation from `@y3f6nk` until you read it precisely: it makes every
*I/O-bearing* call async, and after `@lg5q7y` verification is not I/O-bearing. keripy draws the same
line — `Adjudicator.adjudicate()` is synchronous pure compute; only fetching runs on Doers.
