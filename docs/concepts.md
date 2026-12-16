# Concepts

The words you meet in heti's documentation and API, in the order the [tutorial](tutorial.md) meets them. KERI and ACDC terms come first; heti's own words come last. Each definition is short on purpose. The [KERI specification](https://trustoverip.github.io/kswg-keri-specification/) and the [ACDC specification](https://trustoverip.github.io/kswg-acdc-specification/) are the authority on the protocol terms, and where this page and the code disagree, the code is right and this page has a bug.

## Who talks to whom

```
                  +-------------------------+
                  |        witnesses        |   keep copies of each party's key
                  |   (servers, run by or   |   event log and sign receipts for
                  |    for each party)      |   every event they accept
                  +-------------------------+
                    ^          ^          ^
       publish and  |          |          |  fetch key event logs
       get receipts |          |          |  to check signatures
                    |          |          |
   +--------+   grant (credential + TEL)   +--------+   grant (presentation)   +----------+
   | issuer | ---------------------------> | holder | -----------------------> | verifier |
   |        | <--------------------------- |        | <----------------------- |          |
   +--------+          admit               +--------+          admit           +----------+
```

The issuer and the holder each publish their key history to witnesses. The issuer hands the holder a credential, and the holder hands it on to a verifier. Each receiver checks what it was given against key histories it fetches from witnesses itself, so it never has to take the sender's word for anything. heti runs inside each party's own process; there is no agent service in the middle, and conveying the bytes between parties is your application's job.

## KERI and ACDC

KERI, the Key Event Receipt Infrastructure, is a protocol for identifiers whose keys can change without the identifier changing, and whose history anyone can check without trusting a registry or a certificate authority. ACDC, Authentic Chained Data Containers, is the credential format built on it. Both are specified by the Trust over IP Foundation, and [keripy](https://github.com/WebOfTrust/keripy) is their reference implementation in Python. heti is a library over keripy.

## CESR and qb64

CESR, Composable Event Streaming Representation, is the encoding KERI uses for keys, signatures, digests and the events that carry them. Each value is a short type code followed by the value in base64, so it can travel as text or as binary and still say what it is: the `B` at the start of a non-transferable identifier and the `E` at the start of a digest are CESR codes. keripy calls the text form qb64. heti hands you most values as qb64 strings, and key histories and messages as CESR byte streams.

## Identifier (AID)

An autonomic identifier: a string such as `EOLNy8WD…` that names a party and is derived from that party's own keys. It is self-certifying, which means anyone can check that a signature or a key change belongs to the identifier without asking a registry or a certificate authority. heti's API calls it `aid`; in a user interface it is just an "identifier".

## Key event log (KEL)

The signed, hash-chained, append-only history of an identifier's keys: its inception, then every rotation and every interaction that anchors something. Replaying a KEL from the start gives the identifier's current key state, which is what a verifier checks a signature against. A KEL is evidence: it does not need to come from a trusted place, because every event in it is signed and chained to the one before.

## Witness and receipt

A witness is a server that an identifier's controller designates in its KEL. It keeps a copy of the KEL and signs a receipt for each event it accepts. Verifiers fetch KELs from witnesses, and because several witnesses hold the same receipted history, a controller cannot quietly show one history to one party and a different one to another.

## Key state

What replaying a key event log produces: the identifier's current signing keys and threshold, its commitment to its next keys, its witnesses and witness threshold, its sequence number, and its delegator if it has one. heti returns it as a `KeyState`. A verifier checks a signature against a key state, never against a key the signer simply claims.

## Seal and anchor

A seal is a digest of some other piece of data, placed in a key event. Anchoring something means sealing it in an interaction event of your identifier's key event log, so that it carries the same authority as a signature by the keys current at that point, and cannot later be denied without the denial showing in the history. Credentials, registry events and delegation approvals are all anchored this way. `OwnFacet.anchor` anchors arbitrary data.

## Toad

The witness threshold: how many witness receipts an event needs before it counts as published. It is written into the KEL with the witness set. When heti's `mint`, `rotate` or `issue` gathers fewer receipts than the toad, it raises `e.state.pending.witness.r` and the event still exists locally; `publish()` finishes collecting the receipts later.

## OOBI

An out-of-band introduction: a URL that says where an identifier can be reached, usually one of its witnesses. Resolving an OOBI fetches the identifier's KEL and endpoints, and heti checks them cryptographically, so the URL itself is not trusted. It tells you where to look, not who the party is. A heti facet lists its own OOBIs in `Facet.oobis`, and another party resolves one with `Lockbox.add_other(oobi=...)`.

## Transferable and non-transferable

A non-transferable identifier (it starts with `B`) is a public key and nothing else: it has no KEL, so its key can never change. heti's `heti.ephemeral` bundle works with these. A transferable identifier has a KEL and can rotate its keys; everything `Lockbox.mint` creates is transferable, and only transferable identifiers can issue credentials.

## Rotation

Replacing an identifier's current signing keys. At every establishment event the controller commits to the digests of the next keys, so a rotation must reveal keys that match that earlier commitment; an attacker who steals the current keys cannot rotate to keys of their own. heti's `OwnFacet.rotate` performs one, and `OwnFacet.abandon` rotates to no next keys at all, ending the identifier's life.

## Delegation

A delegated identifier's key events are valid only when its delegator approves them by anchoring a seal in the delegator's own KEL. An organization can use this to issue identifiers to its departments and keep the power to recover them. In heti, `mint(delegator=...)` creates the identifier waiting for approval, `approval_request()` makes the request to send the delegator, the delegator answers with `approve(request=...)`, and `accept(approval=...)` completes it. Every later rotation needs approval again. [Delegate an identifier](guides/delegation.md) walks through it.

## Multisig group

An identifier whose keys are held by several members, each through an identifier of its own, with a signing threshold such as two of three. Every group event needs signatures from enough members. heti's `propose_group`, `join_group` and `assemble_group` run the ceremony. `assemble_group` returns a `Membership`, one member's handle on the group through which it signs and proposes, and `membership.group` is the group's identifier as a `GroupFacet`. [Share an identifier as a group](guides/multisig.md) walks through it.

## ACDC

An authentic chained data container: KERI's verifiable credential. It is a JSON document naming its issuer, its schema, its attributes and usually an issuee, and it may carry rules and edges to other ACDCs. It is not signed directly. Instead its issuer anchors its digest in the issuer's own KEL, directly or through a registry, so a verifier checks it against the issuer's key history.

## SAID

A self-addressing identifier: a digest of a piece of content, written into a field of that same content. It is computed with that field blank and then filled in. Anyone holding the bytes can recompute it, so a SAID names content and proves the content at once, and changing one character produces a different SAID.

## Schema

A JSON Schema that says what an ACDC of one kind must contain, named by its own SAID in its `$id` field. Because the name is a digest, a schema can never be edited, only replaced by a new one. A heti lockbox must learn a schema, with `learn_schema` or `resolve_schema`, before it can issue or verify a credential under it. [Write a credential schema](guides/schemas.md) walks through one.

## Registry and TEL

A registry is where an issuer records the status of a credential it issued. heti gives every credential a registry of its own, made when it is issued, and records its state blinded, so reading the state needs a disclosure the issuer and holder can derive and pass on. Its history is a transaction event log (TEL): an inception event, then an event for the issuance and one for any revocation. Every TEL event is anchored by a seal in the issuer's KEL, so the TEL is as hard to forge as the KEL. A registry is named by the SAID of its inception event, which heti calls `regid`, and heti calls the TEL's bytes the `chain`.

## Issuance and revocation

Issuing a credential from a registry appends an event to the TEL that commits to the credential's SAID with the state `issued`; revoking appends one that changes the state to `revoked`. heti refuses a revoked credential with `e.state.conflict.acdc.revoked.f` rather than reporting it as a state. A holder cannot hide a revocation by withholding the newer TEL: heti checks a presented TEL against the issuer's KEL, which seals every registry event, and refuses one that stops short with `e.input.missing.evidence.registry.f`. Learning that it was revoked, rather than only that the presented copy is stale, takes the grown TEL. The [tutorial](tutorial.md#step-10-revoke-and-what-everyone-then-sees) shows both. heti can also issue a credential directly (`issue_direct`), sealed in the issuer's KEL with no registry, but only under a schema that forbids `rd`; it has no TEL, so there is nothing to revoke it in.

## IPEX grant and admit

IPEX is the Issuance and Presentation Exchange protocol: signed messages that move a credential from one party to another. A grant carries the credential and its TEL and is signed by the sender. The receiver verifies everything and answers with an admit, a signed receipt, or refuses with a spurn. In heti, `OwnFacet.grant` builds the grant and `OwnFacet.admit` verifies it and signs the admit. Both return bytes, and heti does not carry them for you.

## Presentation

Showing a credential you hold to a verifier. In IPEX it is a grant from the holder to the verifier, using the same messages as issuance. When the verifier admits it, heti checks the credential and also checks the grant's signature against the holder's current keys, so the verifier knows who presented it as well as what was presented.

## Lockbox

heti's encrypted store, opened with a passcode, holding a party's private keys and the credentials it keeps. It is a directory on disk. heti generates the passcode (`new_passcode()`), 21 random base64 characters in the format keripy reads, because a passcode is a secret nobody chose. A second secret, the recovery code, protects the keys each identifier will rotate to, and is needed to create, rotate or retire an identifier. `Lockbox.create` makes a lockbox and `Lockbox.open` opens an existing one. See [Keep identifiers in a lockbox](guides/lockbox-and-identifiers.md).

## Facet

One face a party presents: exactly one transferable identifier with its own keys and KEL. A party usually has many, one per relationship, so that its relationships cannot be correlated through a shared identifier. An own facet (`OwnFacet`) is one whose keys are in your lockbox, so it can sign, rotate, issue and grant. An other facet (`OtherFacet`) is somebody else's identifier that your lockbox has resolved from an OOBI. It stays `confirmed=False` until a person says they know who is behind it, because resolving an OOBI proves key history, not identity.

## Verdict

What a heti verification returns. Getting a verdict back means the check passed; every failure raises a `BakoboError` with a stable code such as `e.state.conflict.acdc.revoked.f`, and the code's last letter says whether retrying can help (`r`) or not (`f`). A verdict says what was established and nothing more. For example, an `AcdcVerdict` names the credential's registry state and how fresh heti's view of the issuer was, but makes no judgement about whether the issuer had the authority to say what it said. That judgement is your application's.

## Recency

A required number of seconds, with no default, on every heti call that consults a registry: `verify_acdc`, `admit`, `recheck`. It bounds how old heti's own observation of the issuer's KEL may be when it checks the TEL's anchors. It does not mean that no newer revocation exists. heti cannot know about a TEL event nobody gave it, so a verdict reports the registry state it was shown and how old its observation is, and leaves the policy to you.

## Ephemeral and anchored

heti's two halves, named for how strong a proof each gives. `heti.ephemeral` signs and verifies with bare keys, non-transferable identifiers that never change, and needs no key history, no witnesses and no lockbox. `heti.anchored` works with transferable identifiers: `heti.anchored.consume` verifies their signatures from key histories it fetches, with no keys of its own, and `heti.anchored.produce` holds keys in a lockbox and creates, rotates, issues and grants. [How heti works](how-heti-works.md#two-strengths-of-proof) explains when each is enough.

## Watcher

Anything that can be asked for an identifier's key history: a witness, or a watcher service that keeps watching identifiers for you. In `heti.anchored.consume`, `WitnessWatcher` asks one witness, `RemoteWatcher` asks a watcher service, and `gather` asks several and keeps what each said.

## Courier

heti's optional transport for the bytes ceremonies produce. It leaves them in the recipient's witnesses' mailboxes and fetches them from yours. Without it, carrying those bytes between parties is your application's job. See [Carry messages through witness mailboxes](guides/courier.md).

## Observer and Registrar

A Registrar is a service that distributes updates to credential registries, and an Observer is a small service, included in heti as `python -m heti.observer`, that runs beside a verifier, subscribes to a Registrar, and keeps the latest verified registry histories, so that the verifier can learn of a revocation nobody sent it. A Registrar is run on the issuer's behalf. heti does not include one, the protocol between the two is heti's own and not yet a specification, and no Registrar that speaks it is publicly available yet.

## Egress policy

A rule about which network addresses heti may connect to, passed as `egress=` when a lockbox is opened. heti fetches URLs that other parties chose, and the policy stops a hostile URL from pointing heti at a service inside your own network. See [Deploy heti](guides/deploying.md#limit-where-heti-connects).

## External signer

An object outside the lockbox that holds an identifier's private key, such as a hardware security module, and signs what heti asks it to. See [Keep keys outside the lockbox](guides/external-signers.md).
