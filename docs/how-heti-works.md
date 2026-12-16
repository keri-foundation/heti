# How heti works

This page gives you one picture of heti's moving parts, so that the guides and the reference have something to hang on. It has no code to run. If you have not done the [tutorial](tutorial.md) yet, it is fine to read this first and the tutorial second, or the other way round; each makes the other easier.

The terms in italics below are defined at more length in [Concepts](concepts.md).

## Three parties, and the bytes between them

Most of what heti does involves three roles. An *issuer* says something about somebody, in a signed and checkable form: a club says Ada is a member. A *holder* keeps what was said about it: Ada keeps her membership. A *verifier* is shown it later and checks it: the door at the clubhouse checks Ada's membership before it opens. One party can play all three roles at different times, and a party can be a person, an organization or a piece of software.

```mermaid
sequenceDiagram
    participant Issuer as Issuer (the club)
    participant Holder as Holder (Ada)
    participant Verifier as Verifier (the door)
    participant Witnesses
    Issuer->>Witnesses: publish key history
    Holder->>Witnesses: publish key history
    Issuer->>Holder: grant: the credential
    Holder->>Witnesses: fetch the club's key history
    Holder->>Issuer: admit: a signed receipt
    Holder->>Verifier: grant: the same credential
    Verifier->>Witnesses: fetch the club's and Ada's key histories
    Verifier->>Holder: admit
```

heti runs inside each party's own process, as a library. There is no heti server in the middle, and no service that the parties have to trust. Each party's copy of heti produces bytes for the others and checks the bytes the others send it. Moving those bytes from one party to another is your application's job: over HTTP, through a message queue, as a QR code, or through the optional [courier](guides/courier.md), which uses the witnesses' mailboxes.

The witnesses in the diagram are servers that keep copies of each party's key history. The next three sections say what a key history is and why the witnesses are there.

## Identifiers made from keys

In heti, a party is known by an *identifier*: a string such as `EOLNy8WD…` that is derived from the party's own public keys. Nobody hands it out. Because it is made from keys, anyone holding a signature and the identifier can check that the signature belongs to it, without asking a registry, a certificate authority or the party itself. For an identifier made from one key that never changes, the identifier is all the check needs; for one whose keys rotate, the check also needs its key history, as the next sections explain. KERI, the protocol heti implements, calls such an identifier an autonomic identifier, or AID, and so does heti's API.

The simplest identifier is a single public key, written out with a prefix that says what kind of key it is. heti calls that a *non-transferable* identifier, because its key can never change. If its private key is stolen, the identifier belongs to the thief as much as to its owner, and nothing can fix that except abandoning it.

## A history that lets keys change

Most identifiers worth having need to outlive their keys. KERI does that by giving the identifier a *key event log* (KEL): a signed, append-only history of its keys, in which each event carries a digest of the one before.

```mermaid
flowchart LR
    icp["Inception<br/>current key: A<br/>next key: digest of B"] --> ixn["Interaction<br/>signed by A<br/>anchors a credential"]
    ixn --> rot["Rotation<br/>current key: B<br/>next key: digest of C"]
```

The first event, the inception, names the identifier's current key and also commits to the key that will replace it, by including a digest of that next key rather than the key itself. A *rotation* later reveals the next key, which must match the digest, and commits to the one after it. So a thief who steals the current private key still cannot rotate: rotating needs the next key, which has never been shown to anyone. heti keeps that next key sealed under a *recovery code* you write down and keep apart from everything else, for the same reason.

Replaying a KEL from its first event gives the identifier's current keys, which heti calls its *key state*. Anyone can do the replay. The log does not need to come from a trusted place, because every event in it is signed and chained to the one before; a forged or altered event fails the replay.

An identifier with a KEL is *transferable*: its keys can change. Everything heti creates for you with `mint` is transferable.

## Witnesses keep the history honest

A key history has one weakness that signatures alone cannot fix. Its owner could keep two versions of it, and show one to you and the other to somebody else. Both would replay cleanly.

So when an identifier is created, its owner names a set of *witnesses* in the inception event. A witness is a server that keeps a copy of the KEL and signs a *receipt* for each event it accepts. An event counts as published once enough witnesses have receipted it; that number, the witness threshold, is called the *toad* and is also written into the KEL. Verifiers fetch the history from the witnesses. If the owner shows different histories to different witnesses, anyone comparing them can see it.

Witnesses do not vouch for who owns an identifier. They witness its history, and that is all. Several witnesses run by different operators make a hidden second history hard to keep; several run by one operator make it easy. Choosing them is a decision heti cannot make for you, and [Choose witnesses](guides/witnesses.md) is about how to make it.

## Two strengths of proof

All of this gives heti two kinds of signature to work with, and it keeps them in two separate packages so that one is never mistaken for the other.

An *ephemeral* signature is made by a bare key, a non-transferable identifier. Checking it answers one question: does this verify, right now? That is enough when two services already know each other's keys, or when a key lives only as long as a session. `heti.ephemeral` handles these, and [Sign and verify HTTP requests](guides/http-signatures.md) shows how.

An *anchored* signature is made by an identifier with a key history. Checking it means fetching the history, replaying it, and checking the signature against the keys that were authoritative at a particular point in it. That survives a rotation, and it can tell a signature made before a key was replaced from one made after. `heti.anchored` handles these.

The difference matters most when a key is stolen. A thief with a bare key can sign anything, forever, and every signature verifies. A thief with the current key of a rotating identifier can sign only until the owner rotates, and the history then shows which signatures came after the rotation. heti will not check a transferable identifier's signature the ephemeral way, because that would quietly throw away the protection the history exists to give. It refuses, and the refusal points you at the anchored path.

## Credentials

A credential is a set of claims an issuer makes, in a form anyone can check. heti's credentials are *ACDCs* (authentic chained data containers), the credential format built on KERI. An ACDC is a JSON document that names its issuer, the *schema* it follows, its claims, and usually the holder it was issued to.

An ACDC is not signed directly. Instead its issuer writes a digest of it into the issuer's own KEL. That digest is a *SAID*: a digest that the document carries in one of its own fields, so that the document names itself and any change to it, however small, produces a different name. A verifier checks the credential by finding its SAID in the issuer's key history, which makes the credential exactly as hard to forge as that history. A schema is named by its SAID too, so a schema can never be edited, only replaced.

Whether a credential still stands is recorded in a *registry*: a short log of its own, holding an issuance event and, later, perhaps a revocation. Every registry event is also anchored in the issuer's KEL, so a holder cannot hide a revocation by presenting an old copy of the registry. heti gives every credential a registry of its own and records its state in blinded form, so that only somebody given the matching disclosure can read it.

Credentials move between parties in two signed messages: a *grant*, which carries a credential and its registry, and an *admit*, the receiver's signed receipt. When an issuer grants a credential to its holder, that is issuance. When the holder grants it to a verifier, that is a *presentation*, and the verifier learns both what was presented and who presented it.

## Verifying means replaying

heti never takes anyone's word for anything. When it is handed a signature or a credential, it fetches the key histories involved from the witnesses, or from other sources you name, replays them itself, and checks what it was given against what the replay established. Getting a result back means the check passed. When it does not pass, heti raises an error with a stable code, such as `e.state.conflict.acdc.revoked.f`, and the code says whether trying again could help.

A result says what heti established and stops there. These questions are left to you, and heti's API makes you answer some of them explicitly:

- Whether the signer had the authority to do what it did. heti tells you the club issued Ada's membership; whether the club gets to say who is a member is your policy.
- Whether your sources are independent. heti counts how many sources agreed on a key history, but three witnesses run by one company are three sources and one opinion, and heti cannot see that.
- How fresh is fresh enough. Every check that reads a registry takes a `recency` argument, with no default, which bounds how old heti's view of the issuer may be.
- Whether a person is who an identifier claims to be. Fetching an identifier proves its history is consistent, not who controls it. A contact stays unconfirmed until somebody checks out of band, by phone or in person, and records that they did.

## Inside one party

A party keeps everything heti knows on its behalf in a *lockbox*: an encrypted directory on disk, opened with a passcode heti generates.

```mermaid
flowchart TB
    subgraph lockbox["Lockbox: one party's encrypted directory"]
        own["Own facets<br/>identifiers whose keys are here"]
        other["Contacts (other facets)<br/>identifiers this party has looked up"]
        stuff["Schemas and credentials"]
    end
```

The identifiers a party controls are its *own facets*. A party usually has several, one per relationship, so that the bank and the club cannot correlate what each knows about it through a shared identifier. The identifiers it has looked up are its *contacts*, which heti calls other facets: it learns one by resolving an *OOBI*, a URL that says where an identifier's witnesses can be reached. The lockbox also holds the schemas the party has learned and the credentials it has issued or holds.

The passcode opens the lockbox. The recovery code is separate, and it is needed only to create, rotate or retire an identifier; signing and issuing need the passcode alone. Losing the passcode loses the lockbox. Losing the recovery code means the lockbox's identifiers can never rotate again. [Keep identifiers in a lockbox](guides/lockbox-and-identifiers.md) says how to look after both.

## Where to go next

- The [tutorial](tutorial.md) walks one credential through all of this in Python.
- [Why heti](why-heti.md) does the same work in raw keripy, the KERI library heti is built on, and shows what each version checks.
- The [guides](README.md#guides) take one task each.
- [Concepts](concepts.md) defines every term on this page.
