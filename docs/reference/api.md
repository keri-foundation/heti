# API reference

Every public name in heti, by module, with its signature and a one-line description. This page is generated from the code by `scripts/docs-reference`, so it always matches the version it ships with. The [guides](../guides/http-signatures.md) explain how the pieces are used together.

## heti.ephemeral

Signing and verifying with bare keys, which never change. No lockbox, no witnesses.

### `Dialect`

```python
class Dialect
```

What a verifying dialect provides: a `verify` method returning an `EphemeralVerdict`.

#### `Dialect.verify`

```python
Dialect.verify(*, method: str, path: str, headers) -> EphemeralVerdict
```

### `EphemeralKey`

```python
class EphemeralKey(signer: Signer)
```

A bare Ed25519 key whose public half *is* a non-transferable AID.

#### `EphemeralKey.generate`

```python
EphemeralKey.generate() -> EphemeralKey
```

Create a fresh key from a random seed.

#### `EphemeralKey.from_seed`

```python
EphemeralKey.from_seed(seed: bytes) -> EphemeralKey
```

Recreate a key deterministically from its 32-byte Ed25519 seed.

#### `EphemeralKey.aid`

```python
EphemeralKey.aid  # property
```

The non-transferable AID (qb64) — also the recoverable verifying key.

#### `EphemeralKey.sign`

```python
EphemeralKey.sign(ser: bytes) -> bytes
```

Sign bytes, returning the CESR-qualified signature as qb64 `bytes` (`0B…`).

### `EphemeralVerdict`

```python
class EphemeralVerdict(aid: str, covered: tuple[str, ...]) -> None
```

The outcome of a successful ephemeral verification (a raise means it did not verify).

### `KeriRfc9421Dialect`

```python
class KeriRfc9421Dialect()
```

The KERI flavor of RFC 9421 HTTP message signatures, as KERIA and signify-ts use it.

#### `KeriRfc9421Dialect.sign`

```python
KeriRfc9421Dialect.sign(*, key, method, path, headers=None, fields=None, timestamp=None)
```

Sign an HTTP request, returning the Signify/Signature headers to send.

#### `KeriRfc9421Dialect.verify`

```python
KeriRfc9421Dialect.verify(*, method, path, headers)
```

Verify an HTTP request; return a `EphemeralVerdict` or raise a typed error.

### `VanillaRfc9421Dialect`

```python
class VanillaRfc9421Dialect()
```

Plain RFC 9421 HTTP message signatures with Ed25519 keys, for verifying senders that do not speak KERI.

#### `VanillaRfc9421Dialect.verify`

```python
VanillaRfc9421Dialect.verify(
    *,
    method,
    path,
    headers,
    max_age,
    authorities,
    body=None,
    expected_key=None,
    now=None,
    minimum=<object object>,
)
```

Verify a standard RFC-9421 request; return a `EphemeralVerdict` or raise.

### `sign_request`

```python
sign_request(*, key, method, path, headers=None, fields=None, timestamp=None)
```

Sign an HTTP request with the default KERI RFC-9421 dialect.

### `verify_request`

```python
verify_request(*, method, path, headers)
```

Verify an HTTP request with the default KERI RFC-9421 dialect.

### Constants

| Name | Value | Meaning |
|---|---|---|
| `DEFAULT_FIELDS` | `('Signify-Resource', '@method', '@path', 'Signify-Timesta...` | The request components `sign_request` covers when you name none: the method, the path, the signer and the timestamp. |
| `REQUIRED_FIELDS` | `('signify-resource', '@method', '@path', 'signify-timesta...` | The components every KERI-dialect signature must cover, whatever else it covers. |

## heti.anchored.consume

Verifying signatures from identifiers that can rotate, from key histories you gather. Holds no keys.

### `Agreement`

```python
class Agreement(
    threshold: int,
    agreed: tuple[str, ...],
    lagging: tuple[str, ...],
    duplicitous: tuple[str, ...],
    silent: tuple[str, ...],
) -> None
```

How the sources of a verdict compared: which agreed, which lagged behind, and which said nothing.

### `AnchoredVerdict`

```python
class AnchoredVerdict(
    aid: str,
    key_state: KeyState,
    evidence: Evidence,
    agreement: Agreement,
    delegation: tuple[KeyState, ...] = (),
    covered: tuple[str, ...] = (),
) -> None
```

The result of an anchored verification: the key state it ran against, the evidence, and how the sources agreed.

### `Evidence`

```python
class Evidence(parts: tuple[Segment, ...] = (), silent: tuple[str, ...] = ()) -> None
```

Materials sufficient to establish key state locally, segmented by who supplied them.

#### `Evidence.stream`

```python
Evidence.stream  # property
```

The segments concatenated, for a caller that only wants to feed a parser.

### `KeyState`

```python
class KeyState(
    aid: str,
    sn: int,
    said: str,
    keys: tuple[str, ...],
    threshold: str,
    next_keys: tuple[str, ...],
    next_threshold: str,
    witnesses: tuple[str, ...],
    witness_threshold: int,
    traits: tuple[str, ...],
    delegator: str | None,
    established_at: str,
    latest_ilk: str,
) -> None
```

The key state heti established by replaying evidence.

#### `KeyState.abandoned`

```python
KeyState.abandoned  # property
```

Whether the controller rotated to a null pre-rotation commitment.

### `RemoteWatcher`

```python
class RemoteWatcher(
    *,
    url: str,
    aid: str,
    key: fiki.Key,
    timeout: float = 10.0,
    client: httpx.AsyncClient | None = None,
) -> None
```

One enterprise watcher, pinned to its AID, read with this verifier's fiki key.

#### `RemoteWatcher.key_state`

```python
async def RemoteWatcher.key_state(*, aid: str) -> Segment
```

The watcher's held history for `aid`, with its ages, or a refusal by name.

### `Segment`

```python
class Segment(stream: bytes, source: Source | None, age: float = 0.0, attempt_age: float = 0.0) -> None
```

One source's contribution to the evidence: a self-contained key history stream, and who supplied it.

### `Source`

```python
class Source(aid: str, first_hand: bool, fn: int, observed_at: str) -> None
```

Who supplied a segment of evidence, and whether heti observed the delivery itself.

### `Verifier`

```python
class Verifier(*, watchers, max_age: float | None = None, timeout: float = 10.0, now=time.monotonic) -> None
```

A configured verifier: which sources to ask, how stale an answer may be, and one lock.

#### `Verifier.gather`

```python
async def Verifier.gather(*, aid: str) -> Evidence
```

Ask the watcher set for `aid`'s key history, reusing a recent answer when allowed.

#### `Verifier.judge`

```python
Verifier.judge(*, aid, evidence, as_of=None, threshold=None)
```

Replay evidence under the session's lock.

#### `Verifier.resolve_key_state`

```python
async def Verifier.resolve_key_state(*, aid: str, as_of=None, threshold=None)
```

#### `Verifier.verify`

```python
async def Verifier.verify(*, aid: str, data: bytes, signature, as_of=None, threshold=None)
```

#### `Verifier.verify_request`

```python
async def Verifier.verify_request(
    *,
    method: str,
    path: str,
    headers,
    as_of=None,
    threshold=None,
)
```

### `Watcher`

```python
class Watcher
```

Something heti can ask for an identifier's key history.

#### `Watcher.key_state`

```python
async def Watcher.key_state(*, aid: str) -> Segment
```

### `WitnessWatcher`

```python
class WitnessWatcher(aid: str, url: str, timeout: float = 10.0, client: httpx.AsyncClient | None = None) -> None
```

A client for one witness's key-state endpoint.

#### `WitnessWatcher.key_state`

```python
async def WitnessWatcher.key_state(*, aid: str) -> Segment
```

Fetch `aid`'s key history, or raise — which `gather` reads as silence.

### `gather`

```python
async def gather(*, aid: str, watchers: Iterable[Watcher], timeout: float = 10.0) -> Evidence
```

Ask every watcher for `aid`'s key history and collect what comes back.

### `resolve_key_state`

```python
resolve_key_state(
    *,
    aid: str,
    evidence: Evidence,
    as_of: int | str | None = None,
    threshold: int | None = None,
) -> AnchoredVerdict
```

Establish `aid`'s key state from `evidence`, or raise saying why it could not be.

### `saidify`

```python
saidify(sad: collections.abc.Mapping, *, label: str = 'd') -> dict
```

Return a copy of `sad` with `label` set to its SAID; the input is not changed.

### `verify`

```python
verify(
    *,
    aid: str,
    data: bytes,
    signature: Signature,
    evidence: Evidence,
    as_of: int | str | None = None,
    threshold: int | None = None,
) -> AnchoredVerdict
```

Verify a signature over `data` against the key state at a place in `aid`'s history.

### `verify_request`

```python
verify_request(
    *,
    method: str,
    path: str,
    headers: Mapping[str, str],
    evidence: Evidence,
    as_of: int | str | None = None,
    threshold: int | None = None,
) -> AnchoredVerdict
```

Verify an HTTP request signed by a transferable identifier.

### Constants

| Name | Value | Meaning |
|---|---|---|
| `DEFAULT_TIMEOUT` | `10.0` | Seconds to wait for a source before recording it as silent. |

## heti.anchored.produce

Lockboxes, your own identifiers, credentials, delegation, groups, and everything else that signs.

### `LinkStanding`

```python
class LinkStanding(
    acdc: str,
    registry: str,
    sn: int,
    said: str,
    state: str | None,
    dt: str,
    subsequent: tuple[tuple[int, str, str | None, str | None, str], ...],
) -> None
```

How one linked credential stood, judged at a recorded registry event.

### `AskWatcher`

```python
class AskWatcher(watcher: Watcher) -> None
```

Read `watcher`'s held history for the identifier.

### `AskWitnesses`

```python
class AskWitnesses() -> None
```

Gather the identifier's KEL from its own designated witnesses, as add_other does.

### `Consult`

```python
class Consult(*steps: Step) -> None
```

The same plan for every identifier: `Consult(AskWatcher(remote), UseHeld())`.

#### `Consult.plan`

```python
Consult.plan(*, aid: str) -> tuple[Step, ...]
```

### `KeyStatePolicy`

```python
class KeyStatePolicy
```

Anything that can plan, per identifier, where a verify looks for its key state.

#### `KeyStatePolicy.plan`

```python
KeyStatePolicy.plan(*, aid: str) -> Sequence[Step]
```

### `UseHeld`

```python
class UseHeld() -> None
```

Judge the KEL this lockbox already holds, by the instant it last learned it.

### `AcdcVerdict`

```python
class AcdcVerdict(
    said: str,
    schema: str,
    state: str,
    registry: str | None,
    head_sn: int | None,
    head_said: str | None,
    anchored_at: tuple[int, str],
    binding: str | None,
    observed: tuple[Observation, ...],
    rules: str | None,
    unwalked_edges: str | None,
    walked: tuple[str, ...] | None = None,
    ward_authorization: WardAuthorizationEvidence | None = None,
    links: tuple[LinkStanding, ...] = (),
    rule: object = CURRENT,
    *,
    claims: Mapping[str, object] = <factory>,
) -> None
```

What verifying a credential established: its registry state, its schema, its claims, and how fresh heti's view of the issuer was.

#### `AcdcVerdict.as_of`

```python
AcdcVerdict.as_of  # property
```

The registry events at which each linked credential's standing was judged.

### `AdmitResult`

```python
class AdmitResult(
    admit: bytes,
    verdict: verifying.AcdcVerdict,
    presenter: str | None,
    acdc: bytes,
    tel: bytes | None,
    blinders: bytes | None = None,
    far: tuple[tuple[bytes, bytes | None, bytes | None], ...] = (),
    issuer: str = '',
    issuee: str | None = None,
    grant_said: str = '',
    recipient: str = '',
    message: str | None = None,
) -> None
```

What admitting a grant produced: the receipt, the verdict, and the cargo.

### `Anchored`

```python
class Anchored(aid: str, sn: int, said: str, seals: tuple[dict, ...], at: datetime.datetime) -> None
```

One interaction event an OwnFacet wrote locally, as it stood the moment it was written.

### `OfflineAdmitResult`

```python
class OfflineAdmitResult(
    admit: bytes,
    verdict: object,
    presenter: str | None,
    presenter_key_state: str,
    registry_age: float,
    acdc: bytes,
    blinders: bytes | None,
    issuer: str,
    issuee: str | None,
    grant_said: str,
    recipient: str,
) -> None
```

What an offline admit produced: the online result's facts, plus the two it qualifies.

### `Algorithm`

```python
class Algorithm(*values)
```

A signing algorithm, as a caller names it.

#### `Algorithm.seed_code`

```python
Algorithm.seed_code  # property
```

The CESR code for a private key seed of this algorithm — what minting needs.

#### `Algorithm.key_codes`

```python
Algorithm.key_codes  # property
```

The CESR codes a public key of this algorithm can carry — what reading back needs.

### `Backup`

```python
class Backup(archive: str, size: int, files: int, created: str) -> None
```

What one archive turned out to be: where it went, and how much of it there is.

### `Courier`

```python
class Courier(*, lockbox) -> None
```

A thing the caller constructs and drives, never a thread that idles.

#### `Courier.send`

```python
async def Courier.send(
    *,
    facet,
    recipient: str,
    artifact: bytes,
    timeout: float = 10.0,
) -> tuple[str, ...]
```

Leave one artifact in a party's mailboxes, and return the witnesses that took it.

#### `Courier.fetch`

```python
async def Courier.fetch(
    *,
    facet,
    topic: str,
    witness: str | None = None,
    since: int = 0,
    bound: float = 2.0,
    limit: int = 16,
    cap: int = 4194304,
    skew: float = 2.0,
) -> tuple[Delivery, ...]
```

Take whatever is waiting in one mailbox, under an explicit bound, and close the stream.

### `CredentialEntry`

```python
class CredentialEntry(
    said: str,
    schema: str,
    issuer: str,
    issuee: str | None,
    issued_at: str | None,
    role: str,
    attributes: tuple[tuple[str, str], ...],
    acdc: bytes,
    tel: bytes | None,
    blinders: bytes | None = None,
) -> None
```

One retained credential: the evidence, and what the evidence says about itself.

### `Delivery`

```python
class Delivery(index: int, topic: str, artifact: bytes) -> None
```

One artifact taken off a mailbox, and where in that mailbox it sat.

### `DirectIssuance`

```python
class DirectIssuance(acdc: bytes, kel: bytes, said: str, chain: None = None, nonced: tuple[str, ...] = ()) -> None
```

A credential sealed directly in its issuer's KEL, with no registry chain.

### `Egress`

```python
class Egress(*, allow: Iterable[str] = ()) -> None
```

Reach only the public internet, plus whatever ranges the operator names.

#### `Egress.permits`

```python
Egress.permits(*, address: Address) -> bool
```

Whether heti may connect to `address`: every form of it public or in a named range.

#### `Egress.transport`

```python
Egress.transport() -> httpx.AsyncBaseTransport
```

An httpx transport that checks at connect time and connects to what it checked.

### `Exchange`

```python
class Exchange(said: str, wire: bytes) -> None
```

A signed exn: its SAID, for a later message to point at, and the bytes to convey.

### `Facet`

```python
class Facet(*, lockbox, aid: str) -> None
```

What is true of any AID a party knows about, its own or somebody else's.

#### `Facet.aid`

```python
Facet.aid  # property
```

The identifier. heti's public word is `aid`; keripy's `pre` stays internal.

#### `Facet.alias`

```python
Facet.alias  # property
```

A local nickname, or `None`.

#### `Facet.oobis`

```python
Facet.oobis  # property
```

Where this AID can be reached, widest first.

#### `Facet.key_state`

```python
Facet.key_state  # property
```

Everything a verifier acts on, as plain data — the same shape the consume half returns.

#### `Facet.algorithm`

```python
Facet.algorithm  # property
```

The signing algorithm this identifier uses, or `None` if heti has no name for it.

#### `Facet.inherited`

```python
Facet.inherited  # property
```

What this identifier's witnesses declare about it, such as being test infrastructure.

#### `Facet.naming`

```python
Facet.naming  # property
```

Everything this lockbox remembers about what the identifier is called.

#### `Facet.accepted_weaknesses`

```python
Facet.accepted_weaknesses  # property
```

Which weaknesses in this identifier's construction somebody decided to live with.

#### `Facet.accept_weaknesses`

```python
Facet.accept_weaknesses(*, record: str) -> None
```

Replace the acceptance record whole.

#### `Facet.rename`

```python
Facet.rename(
    *,
    alias: str | None,
    who: str = '',
    role: str = '',
    scope: str = '',
    reflexive: bool = False,
    flags: str = '',
) -> None
```

Change what this facet is called. The AID is untouched.

#### `Facet.kel`

```python
Facet.kel() -> bytes
```

This facet's key history as CESR: events, controller signatures, witness receipts.

#### `Facet.events`

```python
Facet.events() -> tuple[KelEvent, ...]
```

This key history as display lines: one `KelEvent` per event, in order.

### `disclose`

```python
disclose(*, acdc: bytes, reveal: Sequence[int] = (), conceal: Sequence[str] = ()) -> bytes
```

Reduce an ACDC to a partial disclosure, and return the bytes.

### `GroupFacet`

```python
class GroupFacet(*, lockbox, aid: str) -> None
```

A group identifier, as any party sees it, whether or not it is a member.

#### `GroupFacet.members`

```python
GroupFacet.members  # property
```

The signing roster, in the order the identifier was derived from (`smids`).

#### `GroupFacet.rotators`

```python
GroupFacet.rotators  # property
```

The members holding rotation authority (`rmids`).

#### `GroupFacet.complete`

```python
GroupFacet.complete  # property
```

Whether the members' signatures have met the threshold, so the group has key state.

#### `GroupFacet.approved`

```python
GroupFacet.approved  # property
```

Whether a delegated group's latest establishment event has its delegator's seal behind it. A fact about the group, so it reads the same whoever asks.

#### `GroupFacet.credentials`

```python
GroupFacet.credentials(*, role: str | None = None) -> tuple
```

What this group issued and holds, as far as this lockbox keeps it: the record, never a door to act on it.

#### `GroupFacet.refresh`

```python
async def GroupFacet.refresh(*, timeout: float = 10.0)
```

Ask the group's own witnesses what its key history is now.

### `GroupGrant`

```python
class GroupGrant(
    gid: str,
    recipient: str,
    said_acdc: str,
    schema: str,
    regid: str,
    attributes: dict = <factory>,
    carried: tuple[str, ...] = (),
    message: str = '',
    signed: tuple[str, ...] = (),
    is_mine: bool = False,
    acdc: bytes = b'',
    tel: bytes = b'',
    nests: tuple = (),
) -> None
```

What handing this credential to this party, as the group, would commit this member to.

### `GroupMember`

```python
class GroupMember(aid: str, alias: str | None, is_me: bool, key: str, moved: bool | None) -> None
```

One member of a proposed group, as the configuration commits it.

### `GroupProposal`

```python
class GroupProposal(
    gid: str,
    members: tuple[GroupMember, ...],
    threshold: str | tuple[str, ...],
    next_threshold: str | tuple[str, ...],
    witnesses: tuple[str, ...],
    witness_threshold: int,
    delegator: str | None,
    proposer: str,
    is_mine: bool,
) -> None
```

What joining a proposed group would commit this member to.

### `GroupRotation`

```python
class GroupRotation(
    gid: str,
    said: str,
    sn: int,
    prior: str,
    members: tuple[GroupMember, ...],
    rotators: tuple[str, ...],
    departing: tuple[str, ...],
    consented: tuple[str, ...],
    threshold: str | tuple[str, ...],
    next_threshold: str | tuple[str, ...],
    witness_cuts: tuple[str, ...],
    witness_adds: tuple[str, ...],
    witness_threshold: int,
    proposer: str,
    is_mine: bool,
) -> None
```

What joining a proposed **rotation** would commit this member to.

### `HeldGrant`

```python
class HeldGrant(said: str, signed: tuple[str, ...]) -> None
```

A grant received with too few of its sender's signatures, waiting for the rest.

### `Inherited`

```python
class Inherited(
    tags: tuple[str, ...],
    declared: tuple[str, ...],
    silent: tuple[str, ...],
    unasked: tuple[str, ...],
) -> None
```

What an identifier's witness set says about it, and whom this lockbox could not ask.

### `JointGrant`

```python
class JointGrant(grant: bytes, complete: bool, signed: tuple[str, ...]) -> None
```

A grant as far as its members have taken it: the bytes, and whether they are sendable yet.

### `Issuance`

```python
class Issuance(
    acdc: bytes,
    chain: bytes,
    kel: bytes,
    said: str,
    regid: str = '',
    blinder: str = '',
    nonced: tuple[str, ...] = (),
    constructed: str = '',
    updated: str = '',
) -> None
```

What an issuer hands over: genus-pinned artifacts and their credential SAID.

### `Lockbox`

```python
class Lockbox(
    *,
    path: str,
    hby,
    locks: Locks,
    claim: Claim,
    timeout: float,
    now=time.monotonic,
    retention: float = 7200.0,
    key_state: keystate.KeyStatePolicy = Consult(steps=(AskWitnesses(), UseHeld())),
    egress=None,
) -> None
```

One party's private store: created or opened with a passcode, and closed explicitly.

#### `Lockbox.create`

```python
Lockbox.create(
    *,
    path,
    passcode: str,
    recovery: str,
    now=time.monotonic,
    timeout: float = 30.0,
    retention: float = 7200.0,
    key_state: keystate.KeyStatePolicy = Consult(steps=(AskWitnesses(), UseHeld())),
    egress=None,
) -> Lockbox
```

Build a lockbox at `path`, refusing anything already there.

#### `Lockbox.open`

```python
Lockbox.open(
    *,
    path,
    passcode: str,
    recovery: str | None = None,
    now=time.monotonic,
    timeout: float = 30.0,
    retention: float = 7200.0,
    key_state: keystate.KeyStatePolicy = Consult(steps=(AskWitnesses(), UseHeld())),
    egress=None,
) -> Lockbox
```

Open the lockbox at `path`, refusing if there is none or the passcode does not fit.

#### `Lockbox.has_recovery`

```python
Lockbox.has_recovery  # property
```

#### `Lockbox.set_recovery`

```python
Lockbox.set_recovery(*, recovery: str) -> None
```

Give a lockbox from before recovery codes its one permanent code.

#### `Lockbox.back_up`

```python
Lockbox.back_up(
    *,
    path,
    passcode: str,
    archive,
    secret: str | None = None,
    force: bool = False,
) -> archiving.Backup
```

Write the lockbox at `path` into one AES-256 zip, and say what that turned out to be.

#### `Lockbox.restore`

```python
Lockbox.restore(*, archive, path, secret: str) -> archiving.Restoration
```

Unpack an archive into a lockbox at `path`, and say what it could not carry.

#### `Lockbox.path`

```python
Lockbox.path  # property
```

Where this lockbox lives, resolved.

#### `Lockbox.closed`

```python
Lockbox.closed  # property
```

#### `Lockbox.close`

```python
Lockbox.close() -> None
```

Shut the environment and release the path. Calling it twice is not an error.

#### `Lockbox.on_anchor`

```python
Lockbox.on_anchor(*, callback: Callable[[notifying.Anchored], object]) -> Callable[[], None]
```

Call `callback` with an `Anchored` each time an anchor's event is written here.

#### `Lockbox.prune`

```python
Lockbox.prune() -> None
```

Release every held grant whose window has lapsed.

#### `Lockbox.facets`

```python
Lockbox.facets() -> tuple
```

Every facet this lockbox knows about, mine and other people's.

#### `Lockbox.facet`

```python
Lockbox.facet(*, aid: str | None = None, alias: str | None = None)
```

One facet, addressed by its AID or by an alias — never both, and never neither.

#### `Lockbox.pending`

```python
Lockbox.pending() -> tuple[pending.Pending, ...]
```

Everything this party has in flight: what waits, and whose move it is.

#### `Lockbox.learn_witness`

```python
async def Lockbox.learn_witness(*, oobi: str, timeout: float = 10.0) -> str
```

Resolve a witness's OOBI, so this lockbox knows an address and not merely a name.

#### `Lockbox.inherited`

```python
Lockbox.inherited(*, witnesses) -> declaring.Inherited
```

What an identifier naming these witnesses would inherit from their declarations.

#### `Lockbox.add_other`

```python
async def Lockbox.add_other(
    *,
    oobi: str,
    alias: str | None = None,
    timeout: float = 10.0,
) -> OtherFacet
```

Resolve somebody else's OOBI and put them in this lockbox's address book.

#### `Lockbox.present`

```python
async def Lockbox.present(
    *,
    copies,
    schema: str,
    recipient: str,
    context=None,
    far=None,
    message: str = '',
    challenge: str | None = None,
)
```

Grant a credential from the copy a context owns, binding a fresh one on first contact.

#### `Lockbox.remember`

```python
Lockbox.remember(*, aid: str, alias: str | None = None) -> OtherFacet
```

Write an identifier that carries its own key into the address book, under an alias.

#### `Lockbox.mint`

```python
async def Lockbox.mint(
    *,
    witnesses,
    toad: int | None = None,
    alias: str | None = None,
    establishment_only: bool = False,
    do_not_delegate: bool = False,
    delegator: str | None = None,
    algorithm=None,
    timeout: float | None = None,
    recovery: str | None = None,
    signer=None,
    signer_timeout: float | None = None,
)
```

Create a facet: a new transferable AID, witnessed as the caller says and no other way.

#### `Lockbox.attach_signer`

```python
async def Lockbox.attach_signer(*, aid: str, signer, timeout: float | None = None) -> None
```

Bind an external signer to one of this lockbox's identifiers for this session.

#### `Lockbox.learn_schema`

```python
Lockbox.learn_schema(*, raw: bytes) -> str
```

Store a credential schema in this lockbox's immutable tier, and return its SAID.

#### `Lockbox.schemas`

```python
Lockbox.schemas() -> tuple[schemas.SchemaEntry, ...]
```

Every schema this lockbox knows about, known and merely pointed at alike.

#### `Lockbox.schema`

```python
Lockbox.schema(*, said: str) -> schemas.SchemaEntry
```

What this lockbox knows about one schema, or the refusal that it knows nothing.

#### `Lockbox.note_schema`

```python
Lockbox.note_schema(*, said: str, oobi: str) -> None
```

Record that a SAID can be fetched from an OOBI, without fetching it.

#### `Lockbox.resolve_schema`

```python
async def Lockbox.resolve_schema(
    *,
    said: str | None = None,
    oobi: str | None = None,
    timeout: float = 10.0,
) -> str
```

Fetch a schema and learn it, by its SAID or from an OOBI — never both, never neither.

#### `Lockbox.verify_acdc`

```python
async def Lockbox.verify_acdc(
    *,
    acdc,
    tel=None,
    recency,
    timeout: float | None = None,
    far=None,
    blinders=None,
    as_of=None,
    rule=None,
    strict_direct: bool = True,
)
```

Verify an ACDC from bytes, gathering the issuer's KEL for itself.

#### `Lockbox.verify_current_acdc`

```python
async def Lockbox.verify_current_acdc(
    *,
    acdc,
    source,
    freshness,
    recency,
    timeout: float | None = None,
    far=None,
    blinders=None,
    now=time.time,
)
```

Verify an ACDC against the registry state a local Observer holds.

#### `Lockbox.verify_signed_acdc`

```python
async def Lockbox.verify_signed_acdc(
    *,
    acdc: bytes,
    recency: float,
    timeout: float | None = None,
)
```

Verify one signed, unanchored ACDC against the issuer's named establishment event.

#### `Lockbox.verify_nonce_seal`

```python
async def Lockbox.verify_nonce_seal(
    *,
    aid: str,
    nonce: str,
    recency: float,
    timeout: float | None = None,
)
```

Require an exact SealNonce in an AID's verified KEL and return its observation.

### `Membership`

```python
class Membership(*, member, group: GroupFacet) -> None
```

One of my identifiers taking part in a group: the pair a contribution comes from.

#### `Membership.signing`

```python
Membership.signing  # property
```

Whether this member's key counts toward the group's current signing threshold.

#### `Membership.rotating`

```python
Membership.rotating  # property
```

Whether the group's latest prior-next commitment covers this member's next key.

#### `Membership.current`

```python
Membership.current  # property
```

Whether this member can contribute to anything the group does next.

#### `Membership.since`

```python
Membership.since  # property
```

The sequence number of the first establishment event this member took part in, or None while the group's inception is still collecting signatures.

#### `Membership.until`

```python
Membership.until  # property
```

The sequence number of the establishment event that ended both spans, or None while either is open.

#### `Membership.propose_rotation`

```python
Membership.propose_rotation(
    *,
    members=None,
    isith=None,
    nsith=None,
    departing=None,
    cuts=None,
    adds=None,
    toad: int | None = None,
) -> bytes
```

Propose a rotation of this group, and return it as the bytes a courier would carry.

#### `Membership.propose_issuance`

```python
Membership.propose_issuance(
    *,
    schema: str,
    attributes,
    issuee: str | None = None,
    rules=None,
    compact_rules: bool = False,
    stamp: str | None = None,
) -> bytes
```

Propose issuing a credential under this group, in a registry of its own.

#### `Membership.propose_revocation`

```python
Membership.propose_revocation(*, said: str, stamp: str | None = None) -> bytes
```

Propose revoking a credential this group issued, by its SAID.

#### `Membership.propose_grant`

```python
Membership.propose_grant(*, recipient: str, said: str, message: str = '') -> bytes
```

Propose handing a credential this group issued to somebody outside it.

#### `Membership.registries`

```python
Membership.registries() -> tuple
```

The group's registries, one per credential it issued. Listing needs no authority.

#### `Membership.credentials`

```python
Membership.credentials(*, role: str | None = None) -> tuple
```

What the group issued and holds, as far as this lockbox keeps it.

#### `Membership.publish`

```python
async def Membership.publish(*, timeout: float | None = None) -> int
```

Send the group's latest key event to its witnesses again, and report how many have receipted it. Re-sending what is already signed needs no authority.

#### `Membership.forget`

```python
Membership.forget(*, said: str) -> None
```

Stop keeping this lockbox's copy of a credential the group holds. Local, and revokes nothing, so it needs no authority.

#### `Membership.recheck`

```python
async def Membership.recheck(*, said: str, recency, timeout: float | None = None)
```

Re-verify a credential the group holds, against what its registry says now.

#### `Membership.sign`

```python
Membership.sign(*, data: bytes) -> bytes
```

This member's indexed signature over `data` for the group: one contribution, which a verifier accepts only once enough members' contributions satisfy the threshold.

#### `Membership.review`

```python
Membership.review(*, proposal: bytes)
```

Describe what joining `proposal` would commit this member to. Refuses an artifact about any other group: a membership speaks for one group only.

#### `Membership.join`

```python
Membership.join(*, proposal: bytes) -> bytes
```

Contribute this member's signature to `proposal`, which must be this group's.

#### `Membership.assemble`

```python
async def Membership.assemble(
    *,
    proposal: bytes,
    signatures,
    alias: str | None = None,
    timeout: float | None = None,
)
```

Fold the members' contributions into `proposal`, as this member, checking and folding one immutable copy of it.

### `Observation`

```python
class Observation(aid: str, age: float, silent: tuple[str, ...], fresh: bool = False) -> None
```

When heti last observed an issuer's key history, by its own clock.

### `ObservedTel`

```python
class ObservedTel(chain: bytes, arrived: float, gap: bool) -> None
```

What the Observer holds for one registry, and when its last batch arrived.

### `OtherFacet`

```python
class OtherFacet(*, lockbox, aid: str) -> None
```

Somebody else's facet: an address-book entry heti can refresh but never speak for.

#### `OtherFacet.confirmed`

```python
OtherFacet.confirmed  # property
```

Whether a human confirmed who is behind this identifier, over a trusted channel.

#### `OtherFacet.confirmed_ground`

```python
OtherFacet.confirmed_ground  # property
```

What the confirmation rested on, in the words whoever made it used, or empty.

#### `OtherFacet.confirm`

```python
OtherFacet.confirm(*, ground: str = '') -> None
```

Record that a human has checked who is behind this identifier.

#### `OtherFacet.refresh`

```python
async def OtherFacet.refresh(*, timeout: float = 10.0) -> KeyState
```

Fetch this contact's key history again and take up whatever it now establishes.

### `OwnFacet`

```python
class OwnFacet(*, lockbox, aid: str) -> None
```

A facet whose keys this party holds: it can sign, rotate and anchor.

#### `OwnFacet.split`

```python
OwnFacet.split  # property
```

Whether the lockbox cannot produce this facet's committed next key.

#### `OwnFacet.approved`

```python
OwnFacet.approved  # property
```

Whether this facet's latest establishment event has a delegator's seal behind it.

#### `OwnFacet.approval_request`

```python
OwnFacet.approval_request() -> bytes
```

This facet's latest delegated establishment event, for its delegator to seal.

#### `OwnFacet.accept`

```python
async def OwnFacet.accept(*, approval: bytes, timeout: float | None = None) -> KeyState
```

Take up the delegator's approval, then finish this facet's own witnessing.

#### `OwnFacet.approve`

```python
async def OwnFacet.approve(*, request: bytes, timeout: float | None = None) -> bytes
```

Check a delegatee's request and seal it into this facet's own key history.

#### `OwnFacet.sign`

```python
OwnFacet.sign(*, data: bytes) -> bytes
```

Sign `data` with this facet's current key, returning CESR-qualified qb64.

#### `OwnFacet.sign_async`

```python
async def OwnFacet.sign_async(*, data: bytes) -> bytes
```

`sign`, awaited, so it works whoever holds the key.

#### `OwnFacet.sign_request`

```python
OwnFacet.sign_request(
    *,
    method: str,
    url: str,
    headers: Mapping | None = None,
    body: bytes | None = None,
) -> dict[str, str]
```

Sign the KERI HTTP dialect with the current transferable key.

#### `OwnFacet.sign_response`

```python
OwnFacet.sign_response(
    *,
    status: int,
    request=None,
    headers: Mapping | None = None,
    body: bytes | None = None,
    covered=None,
) -> dict[str, str]
```

Sign an RFC 9421 response with the current transferable key, through fiki.

#### `OwnFacet.sign_response_async`

```python
async def OwnFacet.sign_response_async(
    *,
    status: int,
    request=None,
    headers: Mapping | None = None,
    body: bytes | None = None,
    covered=None,
) -> dict[str, str]
```

`sign_response`, awaited, so it works whoever holds the key.

#### `OwnFacet.issue_signed`

```python
OwnFacet.issue_signed(*, schema: str, issuee: str, attributes: Mapping, nonce: str) -> bytes
```

Issue a JSON signed ACDC as an unanchored CESR stream, with no retention.

#### `OwnFacet.publish`

```python
async def OwnFacet.publish(*, timeout: float | None = None) -> int
```

Push this facet's latest event to its witnesses, and report the receipts reached.

#### `OwnFacet.rotate`

```python
async def OwnFacet.rotate(
    *,
    cuts=None,
    adds=None,
    toad: int | None = None,
    timeout: float | None = None,
    recovery: str | None = None,
) -> KeyState
```

Rotate to the pre-committed next keys, and return the state that results.

#### `OwnFacet.anchor`

```python
async def OwnFacet.anchor(*, seals, timeout: float | None = None) -> KeyState
```

Write seals into an interaction event, and return the state that results.

#### `OwnFacet.abandon`

```python
async def OwnFacet.abandon(
    *,
    timeout: float | None = None,
    recovery: str | None = None,
) -> KeyState
```

Rotate to an empty next-key commitment, giving up this facet's future for good.

#### `OwnFacet.issue`

```python
async def OwnFacet.issue(
    *,
    schema: str,
    attributes=None,
    aggregate=None,
    issuee: str | None = None,
    edge=None,
    rules=None,
    compact_rules: bool = False,
    nonce: str | bool | None = None,
    registry: str | None = None,
    timeout: float | None = None,
)
```

Issue a credential in a registry of its own, its state blinded.

#### `OwnFacet.incept_registry`

```python
async def OwnFacet.incept_registry(*, timeout: float | None = None)
```

Incept an empty registry, its salt held here, for a credential not yet issued.

#### `OwnFacet.revoke`

```python
async def OwnFacet.revoke(*, said: str, timeout: float | None = None)
```

Revoke a credential this facet issued, blinding `revoked` on its own registry.

#### `OwnFacet.churn`

```python
async def OwnFacet.churn(*, said: str, timeout: float | None = None)
```

Add a no-op blinded update to a credential's registry, changing nothing it states.

#### `OwnFacet.registries`

```python
OwnFacet.registries() -> tuple
```

Every registry this facet has incepted, and no other facet's.

#### `OwnFacet.credentials`

```python
OwnFacet.credentials(*, role: str | None = None) -> tuple
```

The credentials this facet retains: what it admitted, what it issued, or both.

#### `OwnFacet.forget`

```python
OwnFacet.forget(*, said: str) -> None
```

Drop this facet's retained copy of a credential. **This is not revocation.**

#### `OwnFacet.recheck`

```python
async def OwnFacet.recheck(*, said: str, recency, timeout: float | None = None)
```

Ask whether a retained credential is still good, and answer as of right now.

#### `OwnFacet.grant`

```python
OwnFacet.grant(
    *,
    recipient,
    issuance=None,
    acdc=None,
    tel=None,
    far=None,
    message: str = '',
    blinders=None,
    challenge: str | None = None,
    prior: str | None = None,
) -> bytes
```

Grant a credential: build and sign the IPEX grant exn, and hand back the bytes.

#### `OwnFacet.grant_async`

```python
async def OwnFacet.grant_async(
    *,
    recipient,
    issuance=None,
    acdc=None,
    tel=None,
    far=None,
    message: str = '',
    blinders=None,
    challenge: str | None = None,
    prior: str | None = None,
) -> bytes
```

`grant`, awaited, so it works whoever holds the key.

#### `OwnFacet.issue_direct`

```python
async def OwnFacet.issue_direct(
    *,
    schema: str,
    attributes,
    issuee: str | None = None,
    edge=None,
    rules=None,
    compact_rules: bool = False,
    nonce: str | bool | None = None,
    timeout: float | None = None,
    strict_direct: bool = True,
)
```

Issue an ACDC without a registry, sealing its SAID in this facet's KEL.

#### `OwnFacet.admit`

```python
async def OwnFacet.admit(
    *,
    grant,
    recency,
    timeout: float | None = None,
    message: str = '',
    retention: float | None = None,
    blinders=None,
)
```

Verify a received grant end to end, and sign the receipt only if it all holds.

#### `OwnFacet.admit_offline`

```python
async def OwnFacet.admit_offline(
    *,
    grant,
    kel,
    challenge,
    source,
    freshness,
    recency,
    timeout: float | None = None,
    message: str = '',
)
```

Admit a grant presented face to face, with no network.

#### `OwnFacet.spurn`

```python
OwnFacet.spurn(*, grant, message: str = '') -> bytes
```

Refuse a received grant: a signed refusal that asserts nothing about its validity.

#### `OwnFacet.exchange`

```python
OwnFacet.exchange(
    *,
    route: str,
    recipient: str,
    attributes: Mapping,
    nests=(),
    prior: str | None = None,
    stamp: str | None = None,
)
```

Build and sign a KERI v2 exn under `route`, addressed to `recipient`.

#### `OwnFacet.exchange_async`

```python
async def OwnFacet.exchange_async(
    *,
    route: str,
    recipient: str,
    attributes: Mapping,
    nests=(),
    prior: str | None = None,
    stamp: str | None = None,
)
```

`exchange`, awaited, so it works whoever holds the key.

#### `OwnFacet.propose_group`

```python
OwnFacet.propose_group(
    *,
    members,
    isith,
    nsith=None,
    witnesses,
    toad: int | None = None,
    delegator: str | None = None,
) -> bytes
```

Propose a group this facet is a member of, and return the proposal as bytes.

#### `OwnFacet.review_group`

```python
OwnFacet.review_group(*, proposal: bytes)
```

Describe what joining a proposal would commit this facet to, without committing to it.

#### `OwnFacet.join_group`

```python
OwnFacet.join_group(*, proposal: bytes) -> bytes
```

Sign a proposed group as this member, and return the same shape of artifact back.

#### `OwnFacet.assemble_group`

```python
async def OwnFacet.assemble_group(
    *,
    proposal: bytes,
    signatures,
    alias: str | None = None,
    timeout: float | None = None,
)
```

Fold the members' signatures into the group's inception, and finish what heti can.

#### `OwnFacet.memberships`

```python
OwnFacet.memberships() -> tuple
```

Every group this identifier takes part in, or took part in, as far as this lockbox knows: current ones, pending inceptions, and history.

### `Pending`

```python
class Pending(
    aid: str,
    alias: str | None,
    act: str,
    sn: int,
    said: str,
    waiting_on_me: bool,
    held: int,
    needed: int,
    missing: tuple[str, ...],
) -> None
```

One thing in flight, as a display line — a read model, never an authority.

### `Registry`

```python
class Registry(*, lockbox, aid: str, regid: str) -> None
```

One credential's registry: a read-only handle over the lockbox, never a copy of its state.

#### `Registry.regid`

```python
Registry.regid  # property
```

The registry's SAID — its rip event's `d` — which is its name everywhere.

#### `Registry.alias`

```python
Registry.alias  # property
```

The owner's local nickname for this registry, or `None`. Never a key, never wire.

#### `Registry.chain`

```python
Registry.chain() -> bytes
```

The settled TEL, rip to head, as genus-pinned bytes a caller can convey.

#### `Registry.state`

```python
Registry.state(*, said: str) -> str | None
```

The transaction state this registry's settled chain leaves one credential in.

### `RegistrySource`

```python
class RegistrySource(*, url: str, aid: str) -> None
```

A local Observer, reached over loopback HTTP, whose answers are signed by `aid`.

#### `RegistrySource.read`

```python
async def RegistrySource.read(*, regid: str) -> ObservedTel
```

The Observer's held chain for `regid`. Refuses by name; never falls back.

### `Reresolution`

```python
class Reresolution(aid: str, alias: str | None, role: str, oobis: tuple[str, ...]) -> None
```

One identifier a restored lockbox should establish the whereabouts of again.

### `Restoration`

```python
class Restoration(path: str, created: str, files: int, reresolutions: tuple[Reresolution, ...]) -> None
```

What a restore produced, and what it could not promise about it.

### `Revocation`

```python
class Revocation(chain: bytes, kel: bytes) -> None
```

What a revocation leaves to convey: the grown chain and the KEL evidence behind it.

### `SchemaEntry`

```python
class SchemaEntry(
    said: str,
    raw: bytes | None,
    oobis: tuple[str, ...],
    title: str | None,
    description: str | None,
    attributes: tuple[str, ...],
    shape: tuple[SchemaField, ...] = (),
) -> None
```

One schema this lockbox knows about, and how well it knows it.

#### `SchemaEntry.known`

```python
SchemaEntry.known  # property
```

Whether the bytes are here. The other state is pointed at, and there is no third.

### `SchemaField`

```python
class SchemaField(
    name: str,
    kind: str,
    title: str | None = None,
    description: str | None = None,
    required: bool = False,
    fields: tuple[SchemaField, ...] = (),
    item: SchemaField | None = None,
    choices: tuple[str, ...] = (),
    pattern: str | None = None,
    min_length: int | None = None,
    max_length: int | None = None,
    minimum: float | None = None,
    maximum: float | None = None,
    exclusive_minimum: float | None = None,
    exclusive_maximum: float | None = None,
    refused: str | None = None,
) -> None
```

One field a credential's attribute block declares, and everything a prompt needs of it.

### `ExternalSigner`

```python
class ExternalSigner
```

The four operations heti awaits on a signer that holds keys outside the lockbox.

#### `ExternalSigner.incept`

```python
async def ExternalSigner.incept() -> SignerKeys
```

Make a current key and a next key, and return the one and the other's digest.

#### `ExternalSigner.rotate`

```python
async def ExternalSigner.rotate(*, current: str, last: bool = False) -> SignerKeys
```

Promote the next key to current, and make a new next key unless `last`.

#### `ExternalSigner.keys`

```python
async def ExternalSigner.keys() -> SignerKeys | None
```

Where this signer stands now, or `None` before it has incepted.

#### `ExternalSigner.sign`

```python
async def ExternalSigner.sign(*, data: bytes) -> bytes
```

The raw signature over `data` by the current key.

### `HsmProfile`

```python
class HsmProfile(
    *,
    latency: float = 0.0,
    rate: float | None = None,
    clock=time.monotonic,
    sleep=asyncio.tasks.sleep,
) -> None
```

One HSM's latency per operation and its cap on operations per second.

#### `HsmProfile.wait_turn`

```python
async def HsmProfile.wait_turn() -> None
```

Wait until this HSM would start one more operation, and then for it to finish.

### `SignerKeys`

```python
class SignerKeys(verkey: str, next_digest: str | None) -> None
```

Where a signer stands: its current public key, and the digest of its next one.

### `SoftwareSigner`

```python
class SoftwareSigner(
    *,
    salt: str | None = None,
    index: int | None = None,
    last: bool = False,
    algorithm=None,
) -> None
```

A signer whose keys live in this process's memory, derived from a salt.

#### `SoftwareSigner.salt`

```python
SoftwareSigner.salt  # property
```

The secret every key here derives from.

#### `SoftwareSigner.index`

```python
SoftwareSigner.index  # property
```

The current key's index, or `None` before the signer has incepted.

#### `SoftwareSigner.last`

```python
SoftwareSigner.last  # property
```

Whether the current key is the last, so nothing is committed to after it.

#### `SoftwareSigner.incept`

```python
async def SoftwareSigner.incept() -> SignerKeys
```

#### `SoftwareSigner.rotate`

```python
async def SoftwareSigner.rotate(*, current: str | None = None, last: bool = False) -> SignerKeys
```

As `rotate`; `current=None` promotes unconditionally, which heti never asks for and a test may, to stand in for a call that died after promoting.

#### `SoftwareSigner.keys`

```python
async def SoftwareSigner.keys() -> SignerKeys | None
```

#### `SoftwareSigner.sign`

```python
async def SoftwareSigner.sign(*, data: bytes) -> bytes
```

### `ThrottledSigner`

```python
class ThrottledSigner(inner: ExternalSigner, *, profile: HsmProfile | None = None, **device) -> None
```

Any signer, slowed to an HSM's latency and capped at its rate.

#### `ThrottledSigner.incept`

```python
async def ThrottledSigner.incept() -> SignerKeys
```

#### `ThrottledSigner.rotate`

```python
async def ThrottledSigner.rotate(
    *,
    current: str | None = None,
    last: bool = False,
) -> SignerKeys
```

#### `ThrottledSigner.keys`

```python
async def ThrottledSigner.keys() -> SignerKeys | None
```

#### `ThrottledSigner.sign`

```python
async def ThrottledSigner.sign(*, data: bytes) -> bytes
```

### `SignedAcdcVerdict`

```python
class SignedAcdcVerdict(
    said: str,
    schema: str,
    issuer: str,
    issuee: str,
    u: str,
    proofing_datetime: datetime,
    observed: tuple[Observation, ...],
    proof: str = 'signature',
    *,
    claims: Mapping[str, object] = <factory>,
    signing_establishment_sn: int | None = None,
    signing_establishment_said: str | None = None,
    current_establishment: bool | None = None,
) -> None
```

Authenticated claims from a signature proof, with no KEL anchor assertion.

### `WardAuthorizationEvidence`

```python
class WardAuthorizationEvidence(
    guardian: str,
    ward_core: str,
    ward: str,
    role: str,
    issued: str,
    expires: str | None,
    routes: tuple[tuple[str, tuple[str, ...]], ...],
) -> None
```

Authenticated facts for the caller's ward-action policy; no decision is made here.

### `new_passcode`

```python
new_passcode() -> str
```

A passcode for a new lockbox, made the way `kli passcode generate` makes one.

### `new_recovery_code`

```python
new_recovery_code() -> str
```

Make 160 random bits printable as eight groups of four Crockford digits.

### `Presentation`

```python
class Presentation(copy: str, credential: str, grant: bytes, bound: bool) -> None
```

One presentation from a copy, and whether it was the copy's first.

### `read_acdc`

```python
read_acdc(*, raw: bytes) -> dict
```

The body of a credential, as a plain mapping.

### Constants

| Name | Value | Meaning |
|---|---|---|
| `AT_ACT` | `AT_ACT` | A link standing judged at the moment the credential was issued. |
| `CURRENT` | `CURRENT` | A link standing judged as the registry stands now. |
| `FAR_BYTES_LIMIT` | `262144` | The most bytes of linked credentials one verification will read. |
| `FAR_LIMIT` | `16` | The most linked credentials one verification will follow. |
| `HEAD` | `HEAD` | A link standing judged at the latest registry event heti was shown. |
| `DEFAULT_KEY_STATE` | `Consult(steps=(AskWitnesses(), UseHeld()))` | The default plan for finding an issuer's key history: ask its witnesses, then use the copy held. |
| `CONTACT` | `'contact'` | The role of an identifier this lockbox knows as a contact. |
| `CREDENTIAL` | `'credential'` | The courier topic for grants, admits and refusals. |
| `DELEGATE` | `'delegate'` | The courier topic for delegation requests and approvals. |
| `HELD` | `'held'` | Credentials this identifier holds, for `credentials(role=...)`. |
| `ISSUED` | `'issued'` | Credentials this identifier issued, for `credentials(role=...)`. |
| `MULTISIG` | `'multisig'` | The courier topic for group ceremonies. |
| `TESTNET` | `'testnet'` | The value a witness declares to say it is test infrastructure. |
| `WITNESS` | `'witness'` | The role of an identifier this lockbox knows as a witness. |
| `ONE_TIME` | `ONE_TIME` | A presentation copy meant to be used once. |

## heti.offline

Face-to-face presentation with no network.

### `Engagement`

```python
class Engagement(
    offer: Offer,
    _secret: bytes,
    _state: list = <factory>,
    _guard: threading.Lock = <factory>,
) -> None
```

The verifier's side of one engagement: the offer it shows, and the key that opens answers.

#### `Engagement.create`

```python
Engagement.create(*, verifier: str, channels=('qr',), service: str | None = None) -> Engagement
```

#### `Engagement.challenge`

```python
Engagement.challenge  # property
```

#### `Engagement.encode`

```python
Engagement.encode() -> str
```

The text to show as a QR.

#### `Engagement.open`

```python
Engagement.open(presentation) -> tuple[bytes, bytes]
```

The grant and KEL inside a sealed presentation, or the refusal that says why not.

#### `Engagement.answering`

```python
Engagement.answering()
```

Hold the engagement for one admit, and spend it only if that admit succeeds.

### `Offer`

```python
class Offer(
    verifier: str,
    challenge: str,
    key: str,
    channels: tuple[str, ...] = ('qr',),
    service: str | None = None,
) -> None
```

The public half of an engagement: what the holder reads off the verifier's QR.

#### `Offer.encode`

```python
Offer.encode() -> str
```

#### `Offer.decode`

```python
Offer.decode(text) -> Offer
```

Read an engagement, size then shape then meaning, refusing anything else by name.

### `admit`

```python
async def admit(
    facet,
    *,
    presentation: bytes,
    engagement: Engagement,
    source,
    freshness,
    recency,
    timeout: float | None = None,
    message: str = '',
)
```

The verifier's side: open the presentation with `engagement` and admit what is inside.

### `pack`

```python
pack(*, grant: bytes, kel: bytes) -> bytes
```

Put a grant and the holder's key history into one presentation envelope.

### `present`

```python
present(
    facet,
    *,
    offer: Offer,
    acdc: bytes,
    tel: bytes | None,
    far=None,
    blinders=None,
    message: str = '',
) -> bytes
```

The holder's answer to `offer`: a grant signing its challenge, with this facet's KEL, sealed to its one-time key. Local signing only; nothing here touches a network.

### `seal`

```python
seal(plain: bytes, *, key: str) -> bytes
```

`plain` sealed to an engagement's one-time key, which only that engagement opens.

### `unpack`

```python
unpack(plain: bytes) -> tuple[bytes, bytes]
```

`(grant, kel)` out of an envelope whose lengths account for every byte.

## heti.testing

Key histories built to order and broken one step at a time, scripted sources, and in-process witnesses.

### `Baseline`

```python
class Baseline(
    steps: tuple[Step, ...],
    witness_count: int = 0,
    tally: int | None = None,
    salt: bytes = b'heti-baseline!!!',
    skip_receipts: frozenset[int] = frozenset(),
    skip_events: frozenset[int] = frozenset(),
    resigned: frozenset[int] = frozenset(),
    forged_receipts: frozenset[int] = frozenset(),
    stranger_receipts: frozenset[int] = frozenset(),
    broken_chain: bool = False,
    event_order: tuple[int, ...] | str | None = None,
) -> None
```

A recipe for a valid, witnessed key event log.

#### `Baseline.inception`

```python
Baseline.inception(
    *,
    witnesses: int = 0,
    tally: int | None = None,
    salt: bytes = b'heti-baseline!!!',
) -> Baseline
```

Start a log with an inception event designating `witnesses` witnesses.

#### `Baseline.interact`

```python
Baseline.interact(*, data=None) -> Baseline
```

Append an interaction event — a non-establishment event that advances the log.

#### `Baseline.rotate`

```python
Baseline.rotate(*, data=None) -> Baseline
```

Append a rotation event, moving to the pre-rotated keys.

#### `Baseline.introduced`

```python
Baseline.introduced() -> Material
```

The same replay plus the controller's own signed endpoint designations.

#### `Baseline.delegate`

```python
Baseline.delegate() -> Delegated
```

A recipe for a *new* identifier delegated by this one.

#### `Baseline.abandon`

```python
Baseline.abandon() -> Baseline
```

Append a rotation to a **null** pre-rotation commitment.

#### `Baseline.aid`

```python
Baseline.aid  # property
```

The controller's transferable AID.

#### `Baseline.witnesses`

```python
Baseline.witnesses  # property
```

The designated witnesses' AIDs, in the order the events name them.

#### `Baseline.stream`

```python
Baseline.stream() -> bytes
```

The replay: key events with controller signatures and witness receipts attached.

#### `Baseline.sign`

```python
Baseline.sign(data: bytes) -> bytes
```

Sign as the controller, with the keys authoritative at this point in the recipe.

#### `Baseline.sign_request`

```python
Baseline.sign_request(
    *,
    method: str,
    path: str,
    headers: dict | None = None,
    timestamp: str = '2026-01-01T00:00:00.000000+00:00',
) -> dict
```

Sign an HTTP request as the controller, in the KERI flavour of RFC 9421.

### `Material`

```python
class Material()
```

Anything a fixture can hand to a verifier: a baseline, or a deviation from one.

#### `Material.stream`

```python
Material.stream() -> bytes
```

#### `Material.aid`

```python
Material.aid  # property
```

#### `Material.witnesses`

```python
Material.witnesses  # property
```

#### `Material.segment`

```python
Material.segment(
    *,
    source_aid: str | None = 'BWitness',
    first_hand: bool = True,
    fn: int = 0,
    observed_at: str = '',
) -> Segment
```

Wrap the replay as one source's segment.

#### `Material.evidence`

```python
Material.evidence(
    *,
    sources: tuple[str | None, ...] = ('BWitness',),
    first_hand: bool = True,
) -> Evidence
```

The same replay as it would arrive from each of `sources`.

#### `Material.forked_with`

```python
Material.forked_with(other: Material) -> Material
```

Both branches of a fork, in one segment, as a single source would have supplied them.

#### `Material.mutate`

```python
Material.mutate(*ops) -> Material
```

Apply named deviations, leaving this material untouched.

### `FakeWatcher`

```python
class FakeWatcher(aid: str, material: object = None, silent: bool = False, delay: float = 0.0) -> None
```

A scripted source. Its behaviours are the ones a real watcher can actually exhibit.

#### `FakeWatcher.key_state`

```python
async def FakeWatcher.key_state(*, aid: str) -> Segment
```

### `TemporaryWitnesses`

```python
class TemporaryWitnesses(
    count: int = 2,
    seed: bytes = <factory>,
    aids: list[str] = <factory>,
    urls: dict[str, str] = <factory>,
    chatter: object = <factory>,
    _closers: list = <factory>,
    _mailboxes: list = <factory>,
    _doist: object = None,
    _pump: object = None,
    _pending: list = <factory>,
) -> None
```

Throwaway keripy witnesses, in this process, handing out the OOBIs a lockbox learns.

#### `TemporaryWitnesses.overheard`

```python
TemporaryWitnesses.overheard  # property
```

What the witnesses printed, for whoever wants to look at it.

#### `TemporaryWitnesses.oobis`

```python
TemporaryWitnesses.oobis  # property
```

One OOBI per witness, in the order they were started; empty until `start`.

#### `TemporaryWitnesses.start`

```python
async def TemporaryWitnesses.start() -> TemporaryWitnesses
```

Stand them up, wait for their HTTP servers to bind, and return this pool.

#### `TemporaryWitnesses.oobi`

```python
TemporaryWitnesses.oobi(aid: str) -> str
```

The address a party would be handed out of band for one witness.

#### `TemporaryWitnesses.stop`

```python
async def TemporaryWitnesses.stop() -> None
```

Take them down, and leave nothing on disk that was only ever temporary.

### `break_prior_digest`

```python
break_prior_digest() -> BuildOp
```

Append an event that is validly signed and chains from nothing.

### `drop_event`

```python
drop_event(*, index: int = 0) -> BuildOp
```

Omit one event from the replay, by position in first-seen order.

### `drop_receipts`

```python
drop_receipts(*, sn: int | None = None) -> BuildOp
```

Withhold the witnesses' receipts, from one event or from all of them.

### `receipt_from_stranger`

```python
receipt_from_stranger(*, sn: int = 0) -> BuildOp
```

Receipt the event from an AID that is not in the designated witness set.

### `receipt_over`

```python
receipt_over(*, sn: int = 0) -> BuildOp
```

Have a designated witness receipt something other than the event it names.

### `reorder`

```python
reorder(*, order: tuple[int, ...] | None = None) -> BuildOp
```

Replay the events in some order other than the one they were accepted in.

### `resign_event`

```python
resign_event(*, sn: int = 0) -> BuildOp
```

Sign one event with a key that is not in the key state it must verify under.

### `desync`

```python
desync(*, at: int | None = None, width: int = 8) -> StreamOp
```

Overwrite bytes with material outside CESR's alphabet, so framing is lost.

### `regenus`

```python
regenus(*, major: int, minor: int) -> StreamOp
```

Relabel the replay as a CESR genus version it was not built under.

### `strip_genus`

```python
strip_genus() -> StreamOp
```

Remove the genus-version code, leaving which count-code table applies unstated.

### `truncate`

```python
truncate(*, keep: int | None = None) -> StreamOp
```

Cut the replay short, by default in half.

### `unknown_genus`

```python
unknown_genus(*, code: str = 'DAA') -> StreamOp
```

Label the replay with a genus version no build has a count-code table for.

## heti.errors

The error type every deliberate failure raises, and the functions that test its code.

### `BakoboError`

```python
class BakoboError
```

A failure attributable to the request, identified by its `ErrorCode`.

#### `BakoboError.retryable`

```python
BakoboError.retryable  # property
```

Whether trying the same thing again could help — the disposition token, not a guess.

#### `BakoboError.is_a`

```python
BakoboError.is_a(branch: str) -> bool
```

Whether this error belongs to the class `branch` names; see `is_a`.

#### `BakoboError.is_exactly`

```python
BakoboError.is_exactly(other) -> bool
```

Whether this error is that one condition; see `is_exactly`.

#### `BakoboError.is_like`

```python
BakoboError.is_like(pattern: str) -> bool
```

Whether this error matches a wildcard shape; see `is_like`.

### `ErrorCode`

```python
class ErrorCode(
    code: str,
    title: str,
    detail: str | None = None,
    args: tuple[str, ...] = <factory>,
    hint: str | None = None,
) -> None
```

One registry entry, declared as a literal at module scope.

### `is_a`

```python
is_a(code: str, branch: str) -> bool
```

Whether `code` belongs to the class `branch` names.

### `is_exactly`

```python
is_exactly(code: str, other) -> bool
```

Whether `code` is that one condition.

### `is_like`

```python
is_like(code: str, pattern: str) -> bool
```

Whether `code` matches a wildcard shape.

### Constants

| Name | Value | Meaning |
|---|---|---|
| `ARG_CAP` | `1024` |  |

## heti.config

The configuration file the terminal reads, for applications that want to read it too.

### `Settings`

```python
class Settings(
    source: str,
    raw: bytes,
    oobis: tuple[str, ...],
    toad: int | None,
    language: str = 'en',
    min_witnesses: int | None = None,
) -> None
```

What one configuration file says, and the bytes it said it in.

### `application_file`

```python
application_file(environ=None) -> str
```

Where this machine keeps heti's configuration, whether or not anything is there.

### `language_of`

```python
language_of(settings: Settings | None) -> str
```

Which language to compose in, for a lockbox that may have no configuration at all.

### `load`

```python
load(path: str | os.PathLike | None = None) -> Settings | None
```

Read heti's application configuration, because the caller asked for it.

### `min_witnesses_of`

```python
min_witnesses_of(settings: Settings | None) -> int | None
```

How many witnesses this lockbox asks for, for a lockbox that may have no settings at all.

### `read`

```python
read(path: str | None) -> Settings | None
```

What is configured at `path`, or `None` where nothing is.

### Constants

| Name | Value | Meaning |
|---|---|---|
| `DEFAULT_LANGUAGE` | `'en'` |  |
| `FILE` | `'config.toml'` |  |
| `FOLDER` | `'heti'` |  |
