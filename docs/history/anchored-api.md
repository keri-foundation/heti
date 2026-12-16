> This is a working paper from heti's development, kept for its history. It is not maintained, it may describe things that have since changed, and it cites the project's internal records freely. The current documentation starts at the [README](../../README.md).

# API surfaces — the ephemeral bundle as it stands, and the anchored one proposed

*Derived from `this.i`, which wins wherever the two disagree. Revised 2026-08-06 against the
adversarial panel in [`reviews/2026-08-06-anchored-contract/`](../reviews/2026-08-06-anchored-contract/):
the anchored decisions now are `@nh3txp` as amended by `@4ixjgb` (evidence), `@3j4skx` (agreement),
`@vky5rj` (temporal addressing), `@tynop7` (verdict contents), `@axzxac` (delegated AIDs) and
`@wrhnq3` (wire errors), over `@lg5q7y`, `@oiuds2`, `@y3f6nk`, `@r5w4np` and `@j5r4mt`. Extended
2026-08-15 with the ACDC tranche's shipped surface (§2.5): `@7wd9j4m4` (registries), `@5j6lwe52`
(verify_acdc), `@8ht325vx` and `@8sgnrd8g` (IPEX), over `@89kk7cft`, `@3t2th0fp`, `@2ce9tr0y`,
`@8wgrc4ld`, `@6kennwp9`, `@6me0wc5r`, `@895yr58n` and `@6sky0f0s`.*

## 1. What ships today (`heti.ephemeral`)

```python
class EphemeralKey:
    @classmethod
    def generate(cls) -> EphemeralKey: ...
    @classmethod
    def from_seed(cls, seed: bytes) -> EphemeralKey: ...
    @property
    def aid(self) -> str: ...                       # the non-transferable AID == the verkey
    def sign(self, ser: bytes) -> bytes: ...          # CESR-qualified qb64; Cigar stays internal

@dataclass(frozen=True)
class EphemeralVerdict:                             # renamed from VerifyResult (@nh3txp)
    aid: str
    covered: tuple[str, ...]
    # no timestamp: the caller supplied the headers it came from, and heti deliberately
    # does not check it, so returning it only implied an endorsement (@nh3txp, @p3w5kq)

@runtime_checkable
class Dialect(Protocol):
    def verify(self, *, method: str, path: str, headers) -> EphemeralVerdict: ...

class KeriRfc9421Dialect:
    def sign(self, *, key, method, path, headers=None, fields=None, timestamp=None) -> dict: ...
    def verify(self, *, method, path, headers) -> EphemeralVerdict: ...

class VanillaRfc9421Dialect:
    def verify(self, *, method, path, headers, max_age, authorities, body=None, expected_key=None,
               now=None, minimum=<fiki's default>) -> EphemeralVerdict: ...

def sign_request(*, key, method, path, headers=None, fields=None, timestamp=None) -> dict: ...
def verify_request(*, method, path, headers) -> EphemeralVerdict: ...
```

Five conventions the anchored bundle should inherit, because they are already consistent here:

1. **Keyword-only, everywhere.** No positional arguments in the public surface at all.
2. **Raising, not statuses.** A returned value means it verified. Every failure is a `BakoboError`
   carrying a code; there is no `ok: bool` anywhere, and no `None` for "did not verify".
3. **A protocol plus implementations, plus module-level conveniences** that bind the default
   implementation. `verify_request` is `_DEFAULT_DIALECT.verify`, nothing more.
4. **Plain data crosses the boundary** — `str`, `bytes`, `dict`, `tuple`, frozen dataclasses. No
   keripy type escapes at all.
5. **Sync, because pure.** Nothing here does I/O, so nothing here is `async`.

### Two names fixed before the second bundle exists

Both settled in `@nh3txp` and **shipped**:

- `VerifyResult` → `EphemeralVerdict`, beside `AnchoredVerdict`, on the vocabulary `@lg5q7y` settled,
  minus the self-asserted timestamp it used to return.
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
    """Who supplied a segment, and on what basis heti believes that (`@4ixjgb`, `@hba6o7`)."""
    aid: str                     # the supplying AID
    first_hand: bool             # True when heti observed the delivery; heti sets this, callers must not
    fn: int                      # first-seen ordinal, LOCAL to this source — never compared across sources
    observed_at: str             # ISO-8601, as reported — self-asserted, not checked

@dataclass(frozen=True)
class Segment:
    """One source's self-contained CESR replay: individually parseable, genus-pinned.

    `stream` is CESR — key events with the controller's signatures and the witnesses' receipts
    attached, the object a KSN only points at (`@lg5q7y`) — prefixed with the KERI/ACDC
    genus-version count code so a consumer rejects a table it does not speak instead of
    mis-framing it. `source` is `None` when nothing establishes who supplied the segment: those
    bytes still verify, but the segment counts toward no threshold (`@4ixjgb`).
    """
    stream: bytes
    source: Source | None

@dataclass(frozen=True)
class Evidence:
    """Materials sufficient to establish key state locally, segmented by who supplied them."""
    parts: tuple[Segment, ...]

    @property
    def stream(self) -> bytes: ...    # the concatenation, for callers that only want to feed a parser
```

Evidence is **raw CESR, one endorsed segment per source** — not a structured proof set of parsed
events, and not one blob beside a flat sidecar (`@4ixjgb`). Raw CESR keeps the third-party
re-verification property exact, because the bytes are what any KERI implementation already consumes.
Segmenting keeps that property *per source* and makes omission a set difference over parts rather than
a question nothing can answer: CESR is self-framing with no delimiters, so the join between two
sources' replays inside one blob is invisible by construction.

A segment counts when its provenance is **first-hand or endorsed** (`@hba6o7`). First-hand means heti
observed the delivery itself — it opened the connection, it asked, it saw what came back — so
attribution is its own observation and a signature would be heti attesting to itself. Everything else
is **relayed**, and a relayed segment must carry an endorsement: KERI's own form, a non-controller,
non-witness signature attached to a key event whose attachment carries the endorser's AID, and whose
motivating case in the spec is a watcher replaying events (`spec-body.md:1275`). Without one, an
unsigned assertion of provenance would put an unverified value inside `Agreement`, which is a verdict
field.

Witness receipts do not substitute in the first-hand case. A receipt attests the *event*, not the
delivery, and anyone can replay a receipted event — counting receipts as sources would count a relayer
as a source in its own right.

So `InProcessWatcher`'s segments are first-hand and `RemoteWatcher`'s are relayed. `first_hand` does
not survive serialization: evidence carried to another process arrives relayed, which is correct and
will still surprise someone.

`fn` stays inside a segment as what it is, a local acceptance ordinal. The spec is explicit that
different copies of one KEL may assign different `fn` to the same event, so it orders nothing across
sources; keripy's own `diffState` compares the sequence number and the digest, never `fn`.

### 2.2 The consume half

```python
@dataclass(frozen=True)
class KeyState:
    """Mirrors keripy's KeyStateRecord: everything heti verified that a verifier acts on (`@tynop7`)."""
    aid: str
    sn: int
    said: str                        # digest of the latest event
    keys: tuple[str, ...]
    threshold: str                   # signing threshold (sith, possibly fractional)
    next_keys: tuple[str, ...]       # pre-rotation commitment; empty means ABANDONED
    next_threshold: str
    witnesses: tuple[str, ...]
    witness_threshold: int
    traits: tuple[str, ...]          # config traits: EstablishmentOnly, DoNotDelegate, …
    delegator: str | None            # the delegator's AID, or None for a root AID
    established_at: str              # SAID of the latest establishment event
    latest_ilk: str                  # type of the LATEST event, which may be an `ixn`

    @property
    def abandoned(self) -> bool: ...  # next_keys == (): "MUST be deemed abandoned" (spec-body.md:340)

@dataclass(frozen=True)
class Agreement:
    """How the sources compared. `silent` is the omission tell (`@oiuds2`).

    The threshold governs confidence about duplicity and omission. It is NOT a vote on which key
    state is current: the verdict's state is the highest-sn state cryptographically valid on its
    own evidence, so one source carrying a valid rotation is never outvoted by laggards
    (`@3j4skx`). A count is a count — heti cannot see whether the sources are independent, and
    three endpoints from one vendor are three sources and one observation.
    """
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

# The session a normal caller touches: holds the watcher set and the tiered cache (`@wklziv`),
# and a lock around the replay, never spanning an await (`@vpttan`).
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
(`e.feature.unsupported.aid.trans.f`, `@p3w5kq`), so the handoff should read as one.

The `covered` default on `AnchoredVerdict` is a wart — `resolve_key_state` has no covered components.
The alternative is two result types, which costs more than the wart does.

**Delegated AIDs verify when the evidence carries the chain** (`@8zy2zrh3`). A delegation is a pair
of events in two KELs, so the unit of evidence for a delegated AID is the chain from it up to a root
— which is exactly what keripy's OOBI replay serves, root-first, via `db.cloneDelegation`. Evidence
does not change shape to carry it: a `Segment` is one source's self-contained replay and was never
one-AID. What the verdict gains is `delegation`, the chain's key states with the immediate delegator
first, because a verifier must act on a delegator's `DND`, its abandonment, and any fork above the
subject. Evidence that establishes the subject but not its delegator raises `e.state.missing.kel.r`
**naming the delegator**, since a caller told only that the subject has no key history would go and
fetch more of the subject.

#### `as_of` — the parameter only anchored evidence can offer

Ephemeral evidence can answer exactly one question, "does this verify right now?" Anchored evidence can
answer "was this signature valid under the key state *then*". So both verify calls take `as_of`,
addressing a point in the KEL's own history:

```python
as_of: int | str | None = None      # int = sequence number; str = event SAID; None = latest in evidence
```

**What this is, precisely** (`@vky5rj`). It is historical key-state resolution, which the ephemeral
bundle cannot do at all. It is *not* retrograde immunity: that is a property of **anchored artifacts**,
where a seal binds data to the key state at the KEL location where the seal appears and the signer
therefore cannot choose the position (`spec-body.md:1279`). `verify` derives no position — it answers
the question the caller poses. Seal-anchored verification is a real operation heti has since grown:
it arrived with the ACDC surface (§2.5), closing tick `2lpy`.

The verdict must not out-claim it either: `key_state` reporting sn 3 says the signature verifies under
the keys authoritative at sn 3, never that the artifact *dates from* sn 3.

`None` means **latest in evidence**, not "now". Verification is pure and does no I/O, so it cannot mean
now, and under omission the latest event in evidence may be arbitrarily stale with nothing on the pure
path to bound it. It is still the fail-closed default: a request carries a self-asserted signing
timestamp, so defaulting to the moment the request *claims* would let an attacker nominate the key
state to be judged against, and a signature made with a since-rotated key would pass. Deriving `as_of`
from an artifact's own date reintroduces exactly that hazard in the caller's code — don't.

An `int` names **the authoritative event at that sequence number** after superseding reconciliation,
not the first one seen. keripy's superseding rules make that deterministic and stream-order
independent, which is what keeps the ergonomic address an auditor actually has safe to offer.

A `str` is a qb64 event SAID. A `str` that is not one but parses as a datetime raises
`e.feature.unsupported.addressing.time.f` — `as_of='2026-03-03T00:00:00Z'` is well-typed, and
`Source.observed_at` teaches in this same module that ISO-8601 instants are `str`, so without the
discriminator the refusal below would never fire for the form a caller is likeliest to write.

Asking as of a point the evidence does not reach raises `e.state.missing.kel.r`: retryable, because
gathering more evidence is exactly the remedy.

**Reconciliation order is heti's, and it is stated.** A pure replay holds no standing first-seen
record, so the order is: segments in the order given, events within a segment in stream order. Two
valid conflicting events at one sn still raise duplicity, so a hostile ordering cannot manufacture a
clean verdict when a fork is present in the evidence; a fork *absent* from the evidence is omission,
which pooling defends and ordering never could.

**Time-addressed queries are refused, not omitted.** A wall-clock `as_of` cannot be answered from a KEL
alone — it requires mapping an instant to a KEL location through *somebody's* asserted timestamps: the
controller's own `dt` in the event, which a malicious controller writes, or a witness's or watcher's
first-seen datetime, which is locally observed and not global truth. Accepting a bare `datetime` would
smuggle in a silent choice of whose clock to believe, the same failure mode the required `recency`
keyword exists to prevent (§3). So the two cryptographic forms ship, and a `datetime` raises
`e.feature.unsupported.addressing.time.f` — an explicit refusal that names the missing capability rather
than a `TypeError` — until a real caller needs it and can say whose clock they mean. The same YAGNI this
repo already applied to the non-HTTP context and the vanilla producer. The refusal covers the `str`
form that parses as a datetime, not only a `datetime` object; otherwise it never fires for the spelling
a caller reaches for first.

### 2.3 The watcher port

```python
class Watcher(Protocol):
    """A source of materials, never of answers (`@lg5q7y`).

    One watcher answers with one `Segment` — its own endorsed, genus-pinned replay. `gather`
    assembles the `Evidence` from the set, so the source→bytes binding is never lost in transit.
    """
    async def key_state(self, *, aid: str) -> Segment: ...

class WitnessWatcher:
    """A client for ONE witness's key-state endpoint (`@pskhoz`).

    `GET /query?typ=kel&pre=<AID>` on keripy's witness server, which has no authenticator and
    returns `clonePreIter` bytes — so no keystore, no AID of heti's own, and no hio. One witness
    per watcher, because a component that queried several and merged them would destroy the
    source-to-bytes binding; the in-process *posture* is a set of these that `gather` pools.
    """
    def __init__(self, *, aid: str, url: str, timeout: float = 10.0, client=None) -> None: ...

class RemoteWatcher:
    """Client for the `bakobo/watcher` service. Phase 2 (`@w3r5nk`)."""
```

One design note the panel surfaced, owed to the port rather than to a decision (`@lg5q7y`, corrected):
keripy amortizes cross-source divergence detection over small **notices**, where heti demands a full
stream from every source in the set. A signed KSN used as a *tripwire* — cheap to fetch, compared for
divergence, triggering a full fetch when it disagrees — defers no judgment at all, so it stays
compatible with "heti always verifies" and belongs in this port's design (tick `335c`).

### 2.4 The produce half — shipped

A **lockbox** is the store, a **facet** is one face a party presents — exactly one transferable AID
with its own KEL — and a party is many of them (`@3v6pr7st`, `@9ezdh7cn`). This replaces an earlier
sketch of a one-AID `Party`, which had the arity wrong: a single identifier worn across facets is
exactly the correlation handle isolation exists to deny.

```python
def new_passcode() -> str: ...       # 21 random base64 characters, as `kli passcode generate`
                                     # makes; keep it in a password manager (`@58jdqk6c`)
def new_recovery_code() -> str: ...  # generate once and keep it apart from the lockbox

class Lockbox:
    """One party's private store. heti opens it and owns its lifetime (`@3qsuwul8`)."""
    @classmethod
    def create(cls, *, path, passcode, recovery, now=..., timeout=...,
               retention=..., egress=None) -> Lockbox: ...
    @classmethod
    def open(cls, *, path, passcode, recovery=None, now=..., timeout=...,
             retention=..., egress=None) -> Lockbox: ...
    # egress: url -> bool, asked before heti reaches any address somebody else chose (OOBIs,
    # schemas, the courier, receipting); only True permits, None permits all (`@7kp370s5`).
    # egress=Egress(allow=["10.0.0.0/8", ...]) is heti's own policy for a stranger's URLs: True
    # only when every address the host resolves to is public or in a named range, and on OOBI
    # and schema GETs, courier sends and fetches, and receipting it also connects to the
    # address it checked (`@2pzupjyw`)
    def set_recovery(self, *, recovery) -> None: ...  # legacy lockboxes only
    def close(self) -> None: ...                  # idempotent; also a context manager
    @property
    def closed(self) -> bool: ...
    @property
    def path(self) -> str: ...

    def facets(self) -> tuple[Facet, ...]: ...    # mine and theirs; only the owner ever gets this
    def facet(self, *, aid=None, alias=None) -> Facet: ...   # exactly one addressing mode
    def pending(self) -> tuple[Pending, ...]: ... # what waits, and whose move it is

    @classmethod
    def back_up(cls, *, path, passcode, archive, secret=None, force=False) -> Backup: ...
    @classmethod
    def restore(cls, *, archive, path, secret) -> Restoration: ...

    async def mint(self, *, witnesses, toad=None, alias=None,
                   establishment_only=False, do_not_delegate=False, delegator=None,
                   algorithm=None, timeout=None, recovery=None,
                   signer=None, signer_timeout=None) -> OwnFacet: ...
    async def attach_signer(self, *, aid, signer, timeout=None) -> None: ...  # after each reopen
    async def learn_witness(self, *, oobi, timeout=10.0) -> str: ...
    async def add_other(self, *, oobi, alias=None, timeout=10.0) -> OtherFacet: ...
    def remember(self, *, aid, alias) -> OtherFacet: ...     # non-transferable only; no network

class Facet:
    """An address-book entry: what is true of any AID a party knows about."""
    @property
    def aid(self) -> str: ...
    @property
    def alias(self) -> str | None: ...            # a local nickname, never a key
    @property
    def oobis(self) -> tuple[str, ...]: ...       # bootstrap URL, widened from the KEL
    @property
    def key_state(self) -> KeyState: ...          # the same type the consume half returns
    def kel(self) -> bytes: ...                   # genus-pinned CESR, ready for a `Segment`
    def rename(self, *, alias) -> None: ...

class OwnFacet(Facet):
    """Keys this party holds."""
    @property
    def split(self) -> bool: ...                   # its committed next key is unavailable without the code
    def sign(self, *, data: bytes) -> bytes: ...  # indexed qb64; sync, because it is pure
    async def sign_async(self, *, data: bytes) -> bytes: ...  # the same, whoever holds the key
    def sign_request(self, *, method: str, url: str, headers=None,
                     body: bytes | None = None) -> dict[str, str]: ...
    def sign_response(self, *, status: int, request=None, headers=None, body=None,
                      covered=None) -> dict[str, str]: ...  # RFC 9421, through fiki
    async def sign_response_async(self, **same) -> dict[str, str]: ...  # the same, whoever holds the key
    def issue_signed(self, *, schema: str, issuee: str, attributes,
                     nonce: str) -> bytes: ...  # JSON ACDC plus transferable CESR proof
    async def rotate(self, *, cuts=None, adds=None, toad=None, timeout=None,
                     recovery=None) -> KeyState: ...
    async def anchor(self, *, seals, timeout=None) -> KeyState: ...
    async def abandon(self, *, timeout=None, recovery=None) -> KeyState: ...  # a one-way door
    async def publish(self, *, timeout=None) -> int: ...        # finish a mint short of toad

class ExternalSigner(Protocol):
    """What holds a facet's keys when the lockbox does not (`@0kzj6lfu`, `@5t0f8uuy`)."""
    async def incept(self) -> SignerKeys: ...      # a current key, and the next one's digest
    async def rotate(self, *, current: str, last=False) -> SignerKeys: ...  # only if still current
    async def keys(self) -> SignerKeys | None: ...
    async def sign(self, *, data: bytes) -> bytes: ...  # raw signature bytes

@dataclass(frozen=True)
class SignerKeys:
    verkey: str                                    # qb64 current public key
    next_digest: str | None                        # None once the last key is promoted

class SoftwareSigner: ...      # reference: keys in memory from salt= and index= (`@9pd5q4u5`)
class HsmProfile: ...          # one device: latency= seconds per op, rate= ops per second
class ThrottledSigner: ...     # any signer, on its own profile or a shared one (`@5dmsz9h5`)

class OtherFacet(Facet):
    """Somebody else's. No mutators at all, absent at the type level rather than raising."""
    @property
    def confirmed(self) -> bool: ...              # a human act, never automatic
    def confirm(self) -> None: ...
    async def refresh(self, *, timeout=10.0) -> KeyState: ...  # asks each witness only for what it
                                                  # first saw since it last answered (`@6nwugfvw`)

@dataclass(frozen=True)
class Pending:
    """One thing in flight (`@3k0l2kdk`). A read model over keripy's escrows, never an authority."""
    aid: str
    alias: str | None
    act: str                                      # "delegation-approval" | "witness-receipts"
    sn: int
    said: str                                     # the event waiting; for a delegation, the last
                                                  # ESTABLISHMENT event, which is what is sealed
    waiting_on_me: bool                           # custody, not work — see below
    held: int
    needed: int
    missing: tuple[str, ...]                      # from whom the rest is owed
```

Eight things worth reading twice, each of which cost a design argument:

- **A facet's keys may live outside the lockbox.** `mint(signer=...)` makes an identifier whose
  current and next keys an external signer holds; the lockbox never sees a private key of it. heti
  builds each event, awaits the signer holding no lock, verifies the signature, and submits under
  the identifier's lock, refusing with `e.state.conflict.kel.moved.r` if the key history moved
  meanwhile (`@0kzj6lfu`). The binding lasts one session, so `attach_signer` rebinds after every
  reopen, checking the signer's keys against the KEL. It covers mint, anchor (and so issue and
  revoke), rotate, abandon, publish, `admit`, and the awaited `sign_async`, `grant_async`,
  `exchange_async` and `sign_response_async`; every synchronous signing verb refuses with
  `e.feature.unsupported.external-signer.f` naming itself, pointing at its awaited form where it
  has one (`@57vqcqh6`).

- **The recovery code is separate from the passcode.** `create` requires one; `open` may hold one
  for its lifetime. `mint`, `rotate` and `abandon` accept `recovery=` per act when none is held.
  A legacy lockbox takes its first code through `set_recovery`; existing salty identifiers report
  `split == False` until each has rotated once (`@7eg285mu`). A backup contains sealed next keys
  but never the code, so its owner keeps the two apart.
- **`witnesses` has no default and `toad` has none once witnesses are named.** Incepting without
  witnesses is supported and is a bad posture, so a library default is precisely how the weak
  posture gets adopted silently (`@0wrjurj0`). Applications may default; heti is not the layer that
  knows a deployment's witnesses.
- **A designated witness must already have a known address**, learned by resolving its OOBI. The
  witness set goes into the inception event permanently, so a set naming somewhere heti cannot
  reach is refused before an event exists (`@6rhk39t8`).
- **Falling short of toad raises `e.state.pending.witness.r`, and the event still happened
  locally.** Incepted and witnessed are separate states. A mutator whose own latest event is short
  of toad settles that event and *stops*, so a retry is a resume rather than a second act
  (`@0jqunqv7`); `publish` is the one verb for the case a mint leaves behind.
- **`confirmed` arrives false and no code path sets it.** Resolving an OOBI establishes key state
  and a signed endpoint designation, and nothing whatever about who holds the keys.
- **An alias is never unique**, so an ambiguous lookup raises rather than choosing.
- **`pending()` needs no transport and no background loop**, which is what lets a wallet show a
  queue instead of asking somebody to leave a script running (`@3k0l2kdk`). It reads the escrows
  keripy already keeps, so nothing about it reaches for a courier. `waiting_on_me` is about
  **custody, not work**: a delegation is this party's move only when the delegator's keys are in
  this same lockbox, which is a supported deployment rather than a curiosity (`@8vhr5458`) — so
  the same delegation honestly answers differently from each side. One facet can hold two rows at
  one sequence number, because a delegated event short of its own toad is owed both receipts and a
  seal, and the receipts are what unblock the seal. Own facets only: heti can neither publish for
  somebody else nor approve on their behalf.

### 2.5 Credentials — the ACDC surface, shipped

Every credential gets a registry of its own, a rip/bup chain the issuing facet anchors into its own key history with the `{i, s, d}` event seal, and its state is committed only blinded (`@7dcltme4`, `@7xcwp495`). Registry events are ingested through keripy's own issuer engine, and every registry judgment is keripy's `vet`/`vetBinds`. The public `upd` model is retired: heti issues none and refuses any chain carrying one (`@52nmpc23`). What every verb hands a caller is genus-pinned bytes the deployment's own transport conveys (`@8vhr5458`).

```python
# module level: the holder's own act on bytes it already holds — neither issuance nor
# verification (`@4wyvymuw`, `@9qlhzd30`). No lockbox, no keys, no network.
def disclose(*, acdc: bytes, reveal: Sequence[int] = (),
             conceal: Sequence[str] = ()) -> bytes: ...  # `A` by index; `a` by path
# The body of one ACDC as a plain dict: the parse every verify starts with, refusing what it
# refuses (NOT_AN_ACDC), and verifying nothing (`@4z85jxhl`).
def read_acdc(*, raw: bytes) -> dict: ...
FAR_LIMIT: int        # the most far nodes one verify takes (`@7x58x34w`)
FAR_BYTES_LIMIT: int  # the most bytes one far node's credential may carry

class Lockbox:
    def learn_schema(self, *, raw: bytes) -> str: ...   # immutable tier: SAID-keyed, self-addressing, idempotent
    # strict_direct=True (default): a credential with no registry evidence needs a schema that
    # forbids rd and a {d} seal (sedi-1); False reads it as ACDC v1.0 does (`@8k0xerwm`)
    async def verify_acdc(self, *, acdc, tel=None, recency, timeout=None,
                          far=None, blinders=None, as_of=None, rule=None,
                          strict_direct=True) -> AcdcVerdict: ...
    async def verify_signed_acdc(self, *, acdc: bytes, recency: float,
                                 timeout: float | None = None) -> SignedAcdcVerdict: ...
    async def verify_nonce_seal(self, *, aid: str, nonce: str, recency: float,
                                timeout: float | None = None) -> Observation: ...
    async def verify_current_acdc(self, *, acdc, source: RegistrySource, freshness, recency,
                                  ...) -> AcdcVerdict: ...  # registry state from a local Observer

class RegistrySource:
    """A local Observer over loopback HTTP whose answers are signed by `aid` (`@9xdqkfzx`)."""
    def __init__(self, *, url: str, aid: str) -> None: ...  # off loopback: OBSERVER_NOT_LOCAL
    async def read(self, *, regid: str) -> ObservedTel: ...  # chain, arrived, gap

class OwnFacet(Facet):
    # one registry per credential, its state blinded (`@7dcltme4`, tick 7vhf)
    async def issue(self, *, schema, attributes=None, aggregate=None, issuee=None, edge=None,
                    rules=None, compact_rules=False, nonce=None, registry=None,
                    timeout=None) -> Issuance: ...
    # an empty registry, its salt held here, for a credential issued later with
    # issue(registry=regid); issue accepts only this facet's own, settled, salted, empty
    # registry (`@0w8jq8p5`)
    async def incept_registry(self, *, timeout=None) -> Registry: ...
    async def revoke(self, *, said, timeout=None) -> Revocation: ...
    async def churn(self, *, said, timeout=None) -> Revocation: ...  # a no-op blinded update
    # registry-less, sealed {d}; by default only under a schema whose top level lists no rd and
    # closes with additionalProperties false; strict_direct=False lifts that (`@8k0xerwm`)
    async def issue_direct(self, *, schema, attributes, issuee=None, edge=None,
                           rules=None, compact_rules=False, nonce=None, timeout=None,
                           strict_direct=True) -> DirectIssuance: ...
    def registries(self) -> tuple[Registry, ...]: ...   # every registry it incepted, used or empty; this facet's only (`@3v6pr7st`)
    def grant(self, *, recipient, issuance=None, acdc=None, tel=None,
              far=None, message="", blinders=None, challenge=None,
              prior=None) -> bytes: ...           # prior= is the answered exn's SAID, signed as p (`@27crntey`)
    async def grant_async(self, **same) -> bytes: ...  # grant, whoever holds the key
    async def admit(self, *, grant, recency, timeout=None, message="",
                    blinders=None) -> AdmitResult: ...
    def spurn(self, *, grant, message="") -> bytes: ...  # a signed refusal that asserts nothing
    # any non-IPEX exn, signed by this facet, as one message + attachments group with nests
    # inside it; returns Exchange(said, wire) (`@27crntey`, imbu's Overture agent)
    def exchange(self, *, route, recipient, attributes, nests=(), prior=None,
                 stamp=None) -> Exchange: ...
    async def exchange_async(self, **same) -> Exchange: ...  # exchange, whoever holds the key

class Registry:
    """A read-only handle over one credential's registry; `regid` is the rip's SAID."""
    @property
    def regid(self) -> str: ...
    @property
    def alias(self) -> str | None: ...                  # the owner's nickname, never a key, never wire
    def chain(self) -> bytes: ...                       # the settled TEL, rip to head, genus-pinned
    ISSUED = "issued"; REVOKED = "revoked"
    def state(self, *, said) -> str | None: ...         # through the salt, settled only (`@4z85jxhl`)

@dataclass(frozen=True)
class Issuance:
    acdc: bytes      # JSON, `rd` always present, most-compact SAID (`@2ce9tr0y`, `@89kk7cft`);
                     # `acm` from `attributes`, `acg` from `aggregate` (`@3fp05p2f`)
    chain: bytes     # the settled TEL through this credential's issuing update
    kel: bytes       # the issuer facet's key history with its receipts
    said: str        # the credential's SAID
    regid: str = ""  # its own registry's SAID
    blinder: str = ""                # the issued state's disclosure, qb64

@dataclass(frozen=True)
class DirectIssuance:
    acdc: bytes      # no `rd`; schema-checked before the issuer seals its SAID in the KEL
    kel: bytes       # the issuer's key history containing the direct seal
    said: str
    chain: None      # grant(issuance=...) conveys no TEL

@dataclass(frozen=True)
class Revocation:
    chain: bytes     # no `acdc` field: revoking re-states nothing about the credential's content
    kel: bytes

@dataclass(frozen=True)
class Observation:
    """One consulted KEL's as-of: heti's own view, not anybody's assertion (`@3t2th0fp`)."""
    aid: str
    age: float                       # seconds since heti's own last corroborated gather; 0.0 = fresh
    silent: tuple[str, ...]          # designated witnesses asked during it that gave nothing (`@oiuds2`)

@dataclass(frozen=True)
class WardAuthorizationEvidence:
    guardian: str                    # verified guardianship credential SAID
    ward_core: str                   # verified ward's Core credential SAID
    ward: str                        # the ward AID both credentials name
    role: str                        # the guardianship's a.role (Sam Smith's vectors: parent)
    issued: str                      # its issuedDate value; heti compares it with no clock
    expires: str | None              # its expirationDate value, None when it has none
    routes: tuple[tuple[str, tuple[str, ...]], ...]  # AuthZ route and capability grants

@dataclass(frozen=True)
class AcdcVerdict:
    said: str
    schema: str
    state: str                       # never "revoked" — revoked is a refusal; "anchored" for the direct case
    registry: str | None             # the rip's SAID, or None when the ACDC verified directly
    head_sn: int | None
    head_said: str | None
    anchored_at: tuple[int, str]     # the issuer-KEL (sn, said) couple carrying the decisive seal
    binding: str | None              # 'mutual' | 'oneway' (rd-less, registry→ACDC only) | None (direct)
    observed: tuple[Observation, ...]
    rules: str | None                # the rules section as text: surfaced, never interpreted (`@3pszqp`)
    ward_authorization: WardAuthorizationEvidence | None  # authenticated MG facts, no action decision
    claims: Mapping[str, object]     # keyword-only, defaults to empty; disclosed claims without d labels

@dataclass(frozen=True)
class SignedAcdcVerdict:
    said: str                       # parsed credential SAID
    schema: str                     # schema fitted against the parsed credential
    issuer: str                     # parsed i, whose referenced KEL keys verified the signature
    issuee: str                     # expanded a.i
    u: str                          # top-level challenge nonce
    proofing_datetime: datetime     # timezone-aware RFC 3339 a.proofingDatetime
    observed: tuple[Observation, ...]
    proof: str                      # always "signature"; no KEL anchor claim
    claims: Mapping[str, object]         # keyword-only, defaults to empty; disclosed claims without d labels
    signing_establishment_sn: int | None # KEL sequence referenced by the verified signature
    signing_establishment_said: str | None # KEL establishment-event SAID referenced by the signature
    current_establishment: bool | None   # current as of observed[0].age; None on legacy construction

@dataclass(frozen=True)
class AdmitResult:
    admit: bytes                     # the signed receipt, chained by SAID to the grant it answers
    verdict: AcdcVerdict             # exactly as verify_acdc would render it
    presenter: str | None            # proven against CURRENT keys; None for an untargeted affidavit
    acdc: bytes
    tel: bytes | None                # None for a direct credential; both forms can be re-granted
    blinders: bytes | None           # the disclosures acdc was verified with, one CESR stream
    far: tuple[tuple[bytes, bytes | None, bytes | None], ...]  # (acdc, tel, blinders) per far node
    issuer: str                      # the credential's issuer, as admit judged it
    issuee: str | None               # its issuee; None for an untargeted affidavit
    grant_said: str                  # the admitted grant's SAID, from the verified exn
    recipient: str                   # the grant's ri; one addressed elsewhere is refused by name
    message: str | None              # the grant's a.m exactly as signed; None if not text
```

`grant_said`, `recipient` and `message` are read from the exn whose signature admit checked, so a
verifier binding a presentation to its own challenge needs no second parser (`@2lkvruwz`).

`heti.anchored.consume.saidify(sad, label="d")` returns a copy of a plain JSON mapping with `label`
set to the SAID keripy's `Saider` computes over compact JSON in the mapping's own key order. A
caller that signs something that is not an ACDC, such as a presentation request, names it this
way and signs the SAID; a receiver verifies by recomputing (`@5gp47zn5`).

`verify_signed_acdc` accepts one ACDC with attached CESR transferable indexed signatures in
JSON, CBOR or MGPK form. It fits the learned schema and checks the issuer's signature threshold
against the **establishment event the attachment names** in the verified issuer KEL. This is a
signature proof; it does not imply a seal, a signing time or current credential standing.
`OwnFacet.issue_signed` creates the JSON form using the same schema, format and nested-SAID
checks as ordinary issuance, then signs with the current establishment keys. It does not anchor
or retain the credential. The caller supplies a canonical challenge nonce and an expanded
`a.proofingDatetime` with a timezone offset, since the signed verifier requires both. The
complete CESR stream must fit the verifier's 256 KiB signed-ACDC limit.

`OwnFacet.sign_request` returns headers for the transferable KERI HTTP signature dialect. It
covers `Signify-Resource`, `@method`, `@path`, `Signify-Timestamp`, and `Content-Digest` whenever
`body` is supplied, including an empty body. The digest is SHA-256 in RFC 9530 form. The signed
path is the URL path. This dialect cannot sign a query or fragment, so the method refuses a URL
containing either; the authority remains outside keripy's signature base. Heti's
`verify_request` checks the signed headers against the current KEL key state. A receiver must
compare `Content-Digest` with the bytes it received and enforce timestamp freshness, as imbu's
HTTP authenticator does; `verify_request` has neither body nor clock-policy arguments.
The signed `alg` parameter follows the facet's current key: `ed25519` or
`ecdsa-p256-sha256`. An unrecognized key code is refused before signing.
Both producer verbs refuse an abandoned facet before signing or issuing.

`verify_nonce_seal` separately checks that an exact `SealNonce` occurs in the named AID's
verified KEL. A caller handling a SEDI IAR checks the verdict's `u` against the authenticated
citizen AID and applies its own issuer, schema and proofing-age policy (`@9ku87k5y`).
`current_establishment` compares the verified signature reference with the issuer KEL's latest
establishment event at this call's recency-bounded observation. `True` means current **as of
`observed[0].age`**; a retryable gather failure can leave a rotation unseen within the caller's
recency window. A valid signature by an older observed key still verifies with `False`; the caller
decides whether that is acceptable (`@59m2mwe5`).

Both verdicts expose `claims` from the parsed, fitted credential after its proof succeeds. An
expanded `a` is a map of its disclosed fields. For an expanded aggregate, `claims["A"]` maps
decimal wire indices to disclosed blocks; the aggregate identifier and withheld digest-only
blocks are omitted. Concealed nested blocks and all structural `d` labels are omitted too. heti
recomputes and checks the disclosed section and block SAIDs in the artifact's own encoding before
exposing these values. A compact whole section yields an empty map. Reads return plain JSON values
as copies, so callers cannot mutate the verdict's nested values (`@59m2mwe5`).

Six things worth reading twice, each of which cost a design argument:

- **`AcdcVerdict` carries no presenter field at all — absent, not `None`, not `False`**
  (`@5j6lwe52`). A bytes call has no presenter: verifying a targeted ACDC from bytes proves what
  the artifact *is* and nothing about who conveys it, which is honest for affidavits and
  issuer-side checks and dishonest as "credential verification" (`@8wgrc4ld`). The presenter claim
  lives on `AdmitResult`, where the ceremony that can make it lives.
- **Admitting IS verifying** (`@8ht325vx`). `admit` runs the T4 wrap itself — never a second
  implementation — then the check the bytes path cannot make: the grant's signature against the
  **current** key state of its sender, gathered under the same `recency` (`@8sgnrd8g`), not
  against the establishment event the signer names (the superseded-key window, upstream-ledger `5lnt`).
  A stranger presenting a targeted credential is refused by name; an untargeted one admits with
  `presenter=None`. A credential whose issuee position is concealed — a compacted `a`, a compacted
  `A`, or an `A` whose element 1 travels as its SAID — refuses by name whoever presents it,
  because it cannot be told from an affidavit (`@2zj4n54h`). `spurn` refuses without judging. The negotiation verbs — apply, offer,
  agree — are deferred and refused by name (`@6me0wc5r`, tick `3fyx`).
- **`recency` is required wherever revocation is consulted** — `verify_acdc` and `admit`, keyword,
  no default, `TypeError` when absent (`@3t2th0fp`, closing `@j5r4mt`'s volatile tier). It bounds
  the age of heti's own KEL observations behind the anchor checks, and the verdict reports each
  consulted KEL's true as-of and silence caveat. What it cannot mean is "no newer revocation
  exists": a withheld update is invisible to a fresh KEL gather, and the spec's answer to
  withholding is the relying party's own policy.
- **`verify_acdc(as_of=, rule=)` judges recorded TEL positions** (`@5lt7thzh`). `as_of` maps each reached registry-backed credential SAID to a TEL sequence number or event SAID; a missing position or presented TEL that does not reach it refuses. `rule` receives `(said, near, entry)` for each such link and selects a position or `HEAD`. The shipped `AT_ACT` rule uses each entry and is the default when `as_of` is supplied; `CURRENT` uses the presented head and is the default otherwise. `AcdcVerdict.links` records the judged event and later presented events, and its read-only `as_of` maps link SAIDs to judged event SAIDs for later re-verification. TEL `dt` values are issuer claims reported verbatim; they never decide standing. `as_of` must come from the caller's own record of an acceptance, never from the presenter, because whoever chooses the positions chooses the verdict.
- **A grant carries the whole TEL chain** (`@6kennwp9`) — `acdc` plus `tel` in its `a` section,
  every named artifact riding as a nested substream — because the fork's three-slot grant cannot
  carry the evidence a refusal-by-name of a *revoked* credential requires. This is also how a
  revocation propagates: the grown chain rides the same grant→admit rails the issuance travelled.
- **An `aggregate` issues as an `acg`, and `edge` is how you chain one** (`@3fp05p2f`).
  `attributes` builds an `acm`; `aggregate` builds an `acg`, the ilk Sam Smith's `sedi-age`
  is issued as. `rd` is not lost by that — `acg` is fixed-field with no optional fields,
  so `rd` is *required* rather than permitted, and the revocability the earlier `acm` choice was
  protecting was never at risk. `edge` is a mapping of named edge blocks carrying each far node,
  its schema and the operator, or edge groups (no far node of their own; members are edge blocks or
  further groups; the fork reads an omitted operator `o` as `AND`; Sam Smith's Core
  `guardians` is one, and there `o` is required and must be `AND` or `OR`, `@4xtrpk5s`); heti derives every `d` through the fork's own `Compactor` (the
  section's over the *compact* form, each edge's over the edge alone) and mints every nonce,
  because the fork's builders pass `edge=` through verbatim and a schema declaring that `d` as a
  bare string accepts the empty one they leave. An edge arriving with its own `d` is refused.
  Both arms take edges, because both fork builders do.
- **A presented `far=` set is walked and judged** (`@7x58x34w`). Each entry is an
  `(acdc, tel)` pair; a direct far credential uses `tel=None`. heti validates each far ACDC
  against its schema, gathers its issuer KEL, checks its registry standing or direct seal, and
  asks the fork's edge verifier to judge the operators and schema pins. The same pairs can ride
  in a grant's signed `a.far` manifest. A grant still has one top-level origin in `a.o`; the
  source credentials are evidence for its edges. A caller who omits `far=` gets the older,
  explicitly `unwalked_edges` verdict only for readable `E1E` edges, or Sam Smith's `["E1E", "NI2I"]` pair (`@7us89sk5`).
- **Holder-issued county and age-portrait presentations bind their registry**
  (`@4t2zqly8`). The presentation's top-level `rd` must equal the Core far node's `a.rd`,
  and a county presentation must also match Residence's `a.rd`. Missing, withheld, or different
  source names refuse under `e.proof.binding.presentation-registry.f`. The age credential on
  an age-portrait's `age` edge does not carry this identity-source requirement.
- **Ward graphs bind the named ward to its guardianships** (`@7fmmstlv`, `@4xtrpk5s`). The
  ward's identity is Sam Smith's Core (keripy `80f77b73`, re-pinned to `927c0cb8`) with a `guardians` edge group of up to
  four guardianship edges by `NI2I` under `AND` or `OR`. The Core's issuee must equal each reached
  guardianship's disclosed `a.ward`, the ward's AID in Sam Smith's Guardian (keripy `927c0cb8`, `@9js7t84x`); a Ward AuthZ must name one of the Guardians that group names on
  its authority edge, and a Core with no group authorizes no one. Missing, withheld, or different bindings refuse by name. For a verified
  Ward AuthZ, `ward_authorization` exposes the guardianship's `role` (his vectors: `parent`), its `issued` and `expires` dates, and the AuthZ
  route/capability rows as immutable facts. The caller decides whether its requested action is
  authorized; heti does not map a role or an application route to what the law allows. Standard edge validity
  means revoking a Guardian invalidates any AuthZ resting on it. The Core is refused when its group
  is `AND`; under `OR` it still verifies while another member guardianship is valid, and otherwise
  is refused, or undecided when a member's far node was not presented.
  Profile behavior is pinned to Sam Smith's Guardian 0.1.0 (keripy `927c0cb8`) and Ward AuthZ 1.0.0
  schema SAIDs; Bakobo's retired Ward Core and Guardian 3.0.0 labels refuse. County 2.0.0 and age-portrait 4.0.0 are pinned the same way. A different SAID
  declaring one of those `credentialType` labels refuses under
  `e.feature.unsupported.sedi-profile.f` before profile attributes are read; future
  revisions require a reviewed allowlist update.
- **Disclosed blinded state is an input to judgment** (`@3zy8whss`, `@7dcltme4`). A blinded
  registry is read through keripy's `vetBinds`, which needs a disclosure for every blinded update
  from the head back to the latest one that binds the credential, churn included; pass them as
  `blinders=` (one `Blinder`, several, or their CESR text or bytes) to `verify_acdc`, or let a
  grant carry them. A missing disclosure raises `e.input.missing.blinder.f`; one that does not
  verify raises `e.proof.blind.f`.
- **The salt travels once, sealed** (`@7dcltme4`). `OwnFacet.issue` mints a salt per credential,
  holds it encrypted, and a grant from the issuer to the issuee carries it sealed to each of the
  issuee's current keys (`a.sealed`). The issuee opens it on `admit`, keeps it encrypted only if it
  reproduces every update on the chain, and from then on derives its own disclosures. Every grant
  carries the disclosures a recipient needs (`a.blinders`) — derived from the granting facet's
  salt when it holds one, else from `blinders=` — and never the salt itself, except to the issuee.
  An issuee whose key history the granting lockbox does not hold, including one it has never met,
  is granted the disclosures and no salt; conveying needs no contact (`@24n8tv37`).
- **Admit returns the disclosures it verified with** (`@9zc89rwz`). `AdmitResult.blinders` and
  `OfflineAdmitResult.blinders` are the near credential's disclosures as one CESR stream, or `None`
  where there were none. A verifier is not retained as the credential's holder, so this is its only
  copy: pass it as `blinders=` to `verify_acdc` or `verify_current_acdc` to judge the credential
  again. It reads the chain admit saw, so a later churn or revocation needs a fresh presentation.

- **`rules` on `issue` takes either form the section travels in** (`@6lqnrpkh`): a **mapping** is
  the expanded section — its own `d` alongside the legal language — and a **str** is that section
  compacted to its SAID. Schemas differ in which they take: `sedi-id` and
  `sedi-present-age-portrait` declare the SAID only, while Sam Smith's SEDI schemas, `citation`
  and `org-vet` take either form. The two are not
  text-versus-SAID and build the same credential; what differs is what heti had to be told.
  `compact_rules=True` reduces a mapping to its SAID so a caller holding the document need not
  assert one, and defaults False because compaction discards the language a reader may need. A
  str is refused unless it is a digest — a schema saying only `"type": "string"` will not check
  it — and a mapping whose own `d` disagrees with what its text derives is refused rather than
  silently corrected. An empty or absent `d` is filled on both mapping paths. Either form rides
  the ACDC under the credential's own SAID discipline,
  surfaced by every verdict as text and interpreted nowhere (`@89kk7cft`, `@3pszqp`).
- **heti fills the attribute block's `d`, and a holder conceals a sub-block** (`@9qlhzd30`). Where
  the schema's expanded `a` arm declares a `d`, heti derives it and fills the slot — schema-directed
  for the same measured reason the nonce is, since a block closing `additionalProperties` without
  declaring one is refused at validation before anything anchors. This is what makes a credential
  compactable at all, and it is not cosmetic: a schema that *requires* `a.d` — most of
  `bakobo/schema`'s published corpus — could not be issued before, refused as `'d' is a required
  property`. The slot commits to the block's **most compact** form, where every nested sub-block is
  its bare SAID, which is what lets one be withheld without changing the credential's identity; a
  flat `Saider.saidify` over the expanded block derives a different value and is right only when
  nothing is nested. Even when the outer `a` schema has no `d` slot, issuance checks any nested
  `d` against its block before anchoring; keripy's compact form would otherwise ignore an
  incorrect value that heti's verifier later refuses. The block SAID is deliberately absent from
  `Issuance.nonced`, which reports which *nonce* slots heti minted into — a SAID anyone can read
  off `a.d` and recompute is not one.
  The holder's half is `disclose(acdc=..., conceal=("a/details",))`: `a` names the whole section
  and `a/<label>` one sub-block, matched exactly so `/a` or `a/` are refused rather than read
  charitably. Paths rather than the aggregate arm's wire indices because label-based pathing is the
  attributive form's one advantage over an aggregate. The two polarities are deliberate and do not
  mix — an aggregate withholds unless a block is `reveal`ed, an attribute section travels whole
  unless something is `conceal`ed — and naming both in one call is refused.
- **Registry mutators obey settle-then-stop** (`@0jqunqv7`): a prior act short of toad is resumed,
  never doubled — a retry of the same act gets the artifact the settled act committed to, and a
  verb that finds *somebody else's* act pending settles it and refuses by name, retryably.

## 3. Freshness (`@j5r4mt`)

- Immutable and slowly-changing tiers: `max_age` on `gather`, optional, defaulting to the watcher's
  own poll cadence.
- Volatile tier (TEL revocation): `recency` is a **required** keyword on any call that consults
  revocation status — no default at all, because a default is exactly how a stale "not revoked"
  gets accepted silently. Shipped with credential verification: `verify_acdc` and `admit` both
  demand it, and its honest meaning under v2 registries is the KEL-observation bound of
  `@3t2th0fp` (§2.5), never a no-newer-revocation guarantee.

## 4. Error codes the anchored bundle adds

All from the closed first-descriptor set in `dev/standards/error-codes.md`. These are the bundle's
first `.r` codes — everything ephemeral is `.f` because it is pure (`@x2r7mv`).

| Code | Obstacle |
|---|---|
| `e.input.missing.evidence.f` | Asked to verify with no materials at all. |
| `e.input.format.evidence.f` | A segment is **desynced** — bad tritet, unknown code, mis-framed group. Not truncation (`@wrhnq3`). |
| `e.feature.unsupported.genus.f` | A segment's genus-version code names a CESR table this build does not speak. |
| `e.proof.event.sig.f` | A key event's controller signature does not verify. |
| `e.proof.event.chain.f` | A key event's prior digest does not match the event before it. Match `e.proof.event.` for either (`@2mvzoq`). |
| `e.proof.endorsement.sig.f` | A segment's endorsement signature does not verify, so the source does not count. |
| `e.proof.request.sig.f` | The request signature does not verify — **the same code the ephemeral bundle already raises**, since codes classify by meaning and not by origin. |
| `e.state.conflict.duplicity.f` | Two valid, conflicting versions of an event at one sequence number. |
| `e.state.missing.kel.r` | The evidence does not reach: no KEL for this AID, evidence about a different AID, a segment cut short, or an `as_of` beyond what was supplied. Fetching more is the remedy (`@wrhnq3`). |
| `e.state.pending.escrow.r` | Out-of-order events awaiting a predecessor. |
| `e.state.pending.agreement.r` | The source threshold is not met *yet*. |
| `e.env.watcher.timeout.r` | A watcher did not answer. |
| `e.input.range.kel.f` | A witness sent more than 32 MiB for one key history; read in chunks and stopped at the bound. |
| `e.feature.unsupported.addressing.time.f` | `as_of` was given a wall-clock instant; only sequence numbers and event SAIDs are answerable from evidence alone. |

The produce half adds its own leaves in `heti.anchored.produce.errors`, graded the same way and
listed in `this.i` `@60sgyvuq`. Three families are worth knowing from outside: a passcode not in
the format heti generates is `e.input.format.passcode.f` and a well-formed one that does not open
the lockbox is `e.id.invalid.passcode.f` (`@58jdqk6c`), the lockbox
lifecycle conflicts gather under `e.state.conflict.lockbox.`, and everything wrong with a witness a
caller *named* gathers under `e.input.format.witness.`. The retryable ones are exactly the `.r`
codes — the `e.state.pending.*` family, `e.state.missing.kel.r` and `e.env.oobi.timeout.r`;
everything else is permanent.

A store heti opens adds these, raised by either half (`@023sxlw5`). Each wins over whatever keripy wrapped it in, and over any other code, because nothing else in that home can succeed until an operator acts:

| Code | Obstacle |
|---|---|
| `e.self.resource.store.full.f` | A store has used its whole map. Set `HETI_LMDB_MAP_SIZE` larger and restart; retrying does not help. |
| `e.self.unknown.store.f` | LMDB failed in some other way, named in the detail. |
| `e.self.config.store.map-size.f` | `HETI_LMDB_MAP_SIZE` is not a positive whole number of bytes. |

The recovery code adds these leaves (`@7eg285mu`):

| Code | Obstacle |
|---|---|
| `e.input.format.recovery-code.f` | The supplied text is not a generated recovery code. |
| `e.id.invalid.recovery-code.f` | The code is well formed but does not belong to this lockbox. |
| `e.state.missing.recovery-code.f` | Mint, rotate or abandon needs a code; none is held or supplied. |
| `e.state.missing.lockbox.recovery-code.f` | This older lockbox has no code yet; call `set_recovery` or use the terminal's `recovery` command. |
| `e.state.conflict.lockbox.recovery-code.f` | This lockbox already has a code; replacing it would strand its sealed next keys. |

An external signer adds these leaves (`@5t0f8uuy`, `@57vqcqh6`). Every one of them leaves the key
history exactly as it was:

| Code | Obstacle |
|---|---|
| `e.feature.unsupported.external-signer.f` | A synchronous signing verb, or a delegated inception, on an identifier an external signer holds. `sign_async`, `grant_async`, `exchange_async` and `sign_response_async` are the awaited forms of `sign`, `grant`, `exchange` and `sign_response`. |
| `e.state.missing.signer.f` | The identifier's signer is not attached in this session; `attach_signer` binds it. |
| `e.state.conflict.signer.keys.f` | The signer stands neither where the KEL does nor one promoted rotation ahead, or reports keys heti cannot commit to. |
| `e.state.conflict.signer.local.f` | `attach_signer` on an identifier whose keys the lockbox holds. |
| `e.proof.signer.signature.f` | The signer returned a signature that does not verify against the key it should have used. |
| `e.env.signer.timeout.r` | The signer missed its deadline (`signer_timeout`, absent by default). |
| `e.env.signer.unavailable.r` | The signer raised something heti cannot classify; the cause travels with it. |
| `e.state.conflict.kel.moved.r` | Another event landed while this one was being signed; retrying builds on the new latest event. |

The ACDC surface (§2.5) adds these leaves, translating the fork verifier's own refusals where a
caller's handling genuinely differs (`@5j6lwe52`, `@wrhnq3`); the fork's sentence travels as the
cause, so nothing established is flattened into "something went wrong":

| Code | Obstacle |
|---|---|
| `e.input.format.schema.f` | A schema that does not address itself; `learn_schema` refuses to store it. |
| `e.input.format.schema.dialect.f` | The schema declares a `$schema` other than JSON Schema 2020-12; every issuer and verifier door refuses before weighing the credential (`@5ygc8ygm`). An absent `$schema` is 2020-12. |
| `e.state.missing.schema.f` | The named schema is not in the lockbox — an issuer refuses before anything anchors, a verifier before anything is gathered. |
| `e.input.format.acdc.f` | The ACDC built from the caller's attributes fails its own schema; nothing was issued. |
| `e.state.missing.issuance.f` | Revoking what this registry's chain does not record as issued. |
| `e.state.conflict.revoked.f` | Revoking what is already revoked; the chain gains nothing. |
| `e.state.pending.prior.r` | A mutator found a *different* act short of toad, settled it, and stopped (`@0jqunqv7`). |
| `e.input.format.acdc.bytes.f` | The presented bytes don't read as one ACDC. |
| `e.feature.unsupported.acdc.edges.f` | An edge heti will not accept unwalked: any operator but readable `E1E` or the `["E1E", "NI2I"]` pair; present its far nodes to judge the chain. |
| `e.proof.schema.f` | The ACDC fails validation against the schema it names. |
| `e.input.format.rules.f` | A `rules` str that is not a digest — heti cannot check what a SAID names, only that it is one (`@6lqnrpkh`). |
| `e.proof.rules.said.f` | A `rules` block whose own `d` is not what its text derives; `Saider` would overwrite it silently, so heti stops. |
| `e.proof.attributes.said.f` | A caller-supplied attribute-block `d` that disagrees with what the block's contents derive (`@9qlhzd30`). |
| `e.input.format.nested-said.f` | An ordinary nested application's `d` cannot be issued safely: keripy would treat it as a SAID and omit its value from the credential's commitment. |
| `e.state.missing.conceal.f` | `conceal` named a path this credential carries nothing at — a malformed path, an absent sub-block, or a credential whose `a` heti never saidified. |
| `e.proof.binding.f` | A binding equality failed (`td != acdc.d`, `rd != rip.d`) — the substitution refusal (`@89kk7cft`). |
| `e.proof.binding.presentation-registry.f` | A holder-issued presentation's `rd` differs from an identity source's `a.rd`, or that source withheld or omitted `a.rd`. |
| `e.proof.binding.sedi-age-identity.f` | A credential naming Sam Smith's Age schema is not an `acg`, withholds its edge section, or has no `coreIdentity` edge naming Sam's Core with `E1E` (`@3njsju7c`). |
| `e.proof.binding.sedi-guardians.f` | A Core's `guardians` group has an operator other than `AND` or `OR`, or a member other than `first` to `fourth`, withheld, not naming the guardianship schema, or not `NI2I` (`@4xtrpk5s`). |
| `e.proof.binding.ward-issuee.f` | A guardianship a Core's `guardians` group reaches has a missing, withheld, or different `a.ward` than the Core's issuee. |
| `e.proof.binding.ward-authority.f` | Ward AuthZ rests on a guardianship its ward's Core does not name in its `guardians` group, or the Core has no group (`@4xtrpk5s`). |
| `e.proof.binding.ward-dates.f` | The guardianship a verified Ward AuthZ rests on withholds its `issuedDate`, or the `expirationDate` it has, so the caller could not judge an act against them (`@9js7t84x`). |
| `e.feature.unsupported.sedi-profile.f` | A schema claims a SEDI profile label without a reviewed SAID and version pin. |
| `e.proof.blind.f` | A blinded registry head has no verifiable disclosed state, or the presented blinder does not match it. |
| `e.input.missing.blinder.f` | A blinded registry head was presented without its disclosed state. |
| `e.input.range.blinder.f` | The disclosed blinded state exceeds the input byte limit. |
| `e.input.range.acdc.oversize.f` | The credential passed to `verify_acdc` exceeds 256 KiB, or its registry evidence exceeds 16 MiB; checked before either is parsed. |
| `e.feature.unsupported.group.direct.f` | A group has no joint anchoring ceremony for registry-less direct issuance. |
| `e.proof.anchor.f` | The only seal sits in somebody else's KEL: an endorsement, not a commitment. |
| `e.proof.anchor.shape.f` | A credential presented with no registry evidence is named in its issuer's KEL only by a seal of another shape — `{s, d}`, `{i, s, d}` or a bare digest — and only the digest seal `{d}` commits it (`@8k0xerwm`). |
| `e.proof.credential.registry.f` | A credential with no registry stands under a schema that does not forbid `rd`, so it could have named a registry and its direct seal does not commit it; `issue_direct` refuses to issue under such a schema; neither applies with `strict_direct=False` (`@8k0xerwm`). |
| `e.input.missing.evidence.registry.f` | Judged at the presented head, the issuer's KEL seals events of the credential's registry that the presented chain lacks, any of which could be a revocation (`@3rgwvpsj`). |
| `e.input.missing.evidence.registry.seal.f` | Judged at the presented head, a presented registry event is anchored by a seal that does not name its registry, so withheld updates could not be detected (`@3rgwvpsj`). |
| `e.state.pending.anchor.r` | No anchoring seal in the issuer's KEL as held — the anchor may be in flight, so nothing is established. |
| `e.state.pending.observation.r` | heti's view of a consulted KEL is older than the caller's `recency` bound. |
| `e.state.conflict.acdc.revoked.f` | The verified head records the credential revoked — a refusal, never a warning. |
| `e.state.conflict.attestation.f` | Both a direct seal and registry evidence for one SAID: duplicity one level up. |
| `e.state.conflict.registry.f` | The registry evidence is duplicitous — two anchored events at one `n`, or two registries disagreeing over one credential. |
| `e.input.format.registry.f` | The registry evidence does not verify, permanently — the fork's own sentence rides as the cause. |
| `e.input.format.grant.f` | Not an IPEX grant heti can act on; the envelope refused before anything inside is judged. |
| `e.feature.unsupported.ipex.f` | A negotiation verb — apply, offer, agree — deferred and refused by name (tick `3fyx`). |
| `e.proof.presenter.f` | A targeted credential presented by a party that is neither its issuee nor its issuer (`@8sgnrd8g`). |
| `e.input.missing.issuee.f` | `admit` or `admit_offline` was given a credential whose issuee position is concealed, so neither its targeting nor its presenter can be decided (`@2zj4n54h`). |
| `e.proof.sig.grant.f` | The grant's signature does not verify against its sender's **current** key state (upstream-ledger `5lnt`). |

`e.proof.request.sig.f` is a structural finding, not just a table row: it already lives in
`heti.ephemeral.errors`, and the anchored bundle must raise the identical code for the identical
obstacle. The one-way boundary permits `heti.anchored` to import it from `heti.ephemeral`, which is the
cheap answer; the alternative — a shared registry — cannot go in `heti.errors`, which `@cohnne` keeps
free of anything heti-specific so it can be lifted to `bakobo.errors` wholesale.

## 5. What this surface implies for the async story

Only `gather` and the produce operations that touch the network are `async`. `sign` is not, because
it is local computation; nor are `create`, `open`, `facet`, `facets`, `rename`, `confirm` or
`close`, which touch only the lockbox's own store. `verify_request` and `resolve_key_state` are
sync, which looks like a deviation from `@y3f6nk` until you read it precisely: it makes every
*network*-bearing call async, and after `@lg5q7y` verification consults no peer. keripy draws the same
line — `Adjudicator.adjudicate()` is synchronous pure compute; only fetching runs on Doers.

Replay does need a keripy database to accumulate into, since LMDB has no anonymous mode. That is a
memory-mapped scratch environment, not a peer and not a dependency: the pure calls take an optional
one and make their own otherwise, and `Verifier` holds one for the session (`@wklziv`).
