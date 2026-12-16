# Why heti is shaped this way

The guides say how to use heti. This page says why it is built the way it is, for anyone deciding whether heti fits their problem, or changing heti itself. Each section names a choice and the reason for it.

## A library, not a service

heti runs inside each party's own process. There is no agent server in the middle, as there is with [KERIA](https://github.com/WebOfTrust/keria), and nothing to deploy beside your application except witnesses. A web service, a command-line tool, a wallet backend and a batch job each use the same calls.

The cost is that heti does less on your behalf than a service could. It does not move bytes between parties, it runs no background loop beyond the connections it keeps to witnesses, and it decides nothing about what you should accept. Each of those is your application's, and heti tries to make them easy to do rather than doing them for you: the [courier](../guides/courier.md) moves bytes if you ask it to, `pending()` lists what is waiting, and a verdict says exactly what was established so that your policy has something precise to act on.

heti is a peer of keripy rather than part of any one application, and it is released under Apache-2.0.

## Two strengths of proof

The obvious way to divide a library like this is into proving and verifying. heti does not, because that division does not hold up. A verifier taking part in a credential exchange must sign its own messages, so a verifier is a party with keys too.

The division heti uses is how much a signature can prove. A signature from a bare key proves only that the key signed, and says nothing about when. If the key is stolen, a forgery made today is indistinguishable from a genuine signature made last year. heti calls that ephemeral proof, and `heti.ephemeral` deals only in it: bare keys, which never change, and the HTTP message signatures KERIA and signify-ts use. A signature from an identifier with a key history can be placed in that history, before or after a rotation, so a key replaced after a compromise stops being able to sign for the identifier. heti calls that anchored proof, and it is what `heti.anchored` exists for. [How heti works](../how-heti-works.md#two-strengths-of-proof) says when each is enough.

The two are bundles of features rather than layers, and the dependency runs one way: `heti.anchored` may use `heti.ephemeral`, never the reverse. `heti.ephemeral` refuses an identifier that can rotate, with `e.feature.unsupported.aid.trans.f`, rather than check it against one key and call that verification.

## Verifying needs no keys

`heti.anchored` has two halves. `consume` verifies from key histories it is given or gathers, and holds no keys, no lockbox and no identifier of its own. `produce` holds keys and does everything that signs. The split exists so that a verifier with no identity of its own, such as a service checking signatures on incoming requests, carries no key material it would have to protect. `tests/anchored/test_import_boundary.py` fails if `consume` ever imports `produce`.

## heti always does the checking itself

A verifier could ask some trusted service whether a signature is valid and take its word. heti never does. Every source, whether a witness, a watcher service or a holder presenting a credential, is treated as a source of bytes, never of answers, and heti replays the key history itself before saying anything. A watcher saves heti the work of fetching, never the work of judging.

This makes a lying source harmless in one direction and dangerous in another. A source that hands over a forged history is caught, because the replay fails. A source that hands over a genuine history with the latest rotation left off is not, because what it handed over is internally consistent. The only defense against omission is asking several independent sources and comparing, which is what `gather` and the agreement threshold do.

heti counts sources; it cannot see whether they are independent. Three witnesses run by one operator are three sources and one observation. So `Agreement` reports counts and names, and the documentation never presents the count as a level of assurance.

## A verdict or an error

Every check returns a verdict when it passes and raises when it does not. There is no boolean result to forget to test, and no verdict in a "failed" state that a caller might mistake for a passing one. A verdict says what was established and nothing more. An `AcdcVerdict`, for example, says what the registry shows and how fresh heti's view of the issuer was, and makes no judgment about whether the issuer had the authority to say what the credential says.

Errors carry codes because messages are for people and change, while a program needs something stable to branch on. The codes are hierarchical, so that a handler for a class of failure keeps working as heti adds new ones, and each ends in `r` or `f`, so that "should I retry?" has an answer that is not a guess. [Handle errors](../guides/errors.md) has the details.

## Freshness is always yours to state

Some of what a verifier relies on never changes, such as a schema or a past key event. Some changes slowly, such as an identifier's current keys. Some can change at any moment, such as whether a credential has been revoked. A verifier that silently reuses an old view of the last kind accepts revoked credentials. So every call that reads a registry takes `recency`, how old heti's view of the issuer may be, with no default. A default would be a policy decision heti made on your behalf without your noticing.

## Conventions that hold everywhere

A few rules hold across the whole public surface, so that you can rely on them without checking each function:

- Arguments are keyword-only wherever a call takes more than one thing, so a call reads the same whatever order it is written in. The exceptions take their one obvious subject first: the facet that acts, in `heti.offline` (`present(ada, offer=...)`), or the single value a small helper works on.
- A returned value means success, and every deliberate failure raises a `BakoboError`.
- What crosses into or out of heti is plain data: strings, bytes, dictionaries, tuples and frozen dataclasses. No keripy object escapes, so keripy's internals can change without breaking your code.
- Calls that fetch over the network are `async`, and calls that only judge what they are given are not. Nothing in `heti.ephemeral` does any input or output, so nothing in it is `async`.
- Every public entry point is safe to call from any thread. Each pure verification replays into its own scratch database, because two verifications sharing one keripy database can see each other's half-built state, and that was measured to produce a stale key state with no error: a signature verifying under a key that had been rotated away. A `Verifier` serializes its replays for the same reason, so for more throughput use more of them, not more threads on one.

## Secrets nobody chose

heti generates passcodes and recovery codes, and its documentation asks you to use those rather than make your own, because a secret somebody chose is easier to guess. The recovery code is kept apart from the passcode because they protect different things. A thief with the lockbox and its passcode can sign as you, which is bad, but cannot rotate your keys first, which would be worse: whoever rotates first controls the identifier from then on.

## Changes to keripy

heti installs a fork of keripy, pinned to one commit, because it relies on changes still under review upstream. [Install heti](../installing.md#which-keripy-heti-uses) lists them. Importing heti also replaces five keripy methods in the running process, in `heti/anchored/produce/keripatch.py`, each to fix or speed up a specific behavior heti depends on:

| keripy method | What heti's replacement changes |
|---|---|
| `keri.core.eventing.Kever.locallyContributedIndices` | Answers for every key a group member has ever held, rather than raising when a member removed from a group processes the rotation that removed it. |
| `keri.core.eventing.Kevery.fetchWitnessState` | Reads the witness list in force at an event from key state where it can, instead of walking the history. Same answers, faster. |
| `keri.db.basing.Baser.fetchLastSealingEventByEventSeal` | Finds the event that sealed something through an index, instead of scanning the key history from the start. Same answers, faster. |
| `keri.vdr.regeventing._scanKel` | The same index, for the scan that checks each registry event's anchor. Same answers, faster. |
| `keri.app.indirecting.QueryEnd.on_get` | Lets a witness running in a process that imported heti answer a key history query from a given position, so a verifier fetches only what is new. A witness without it ignores the position and sends the whole history. |

A keripy application running in the same process as heti gets these replacements too. The ones that speed keripy up are tested to give the same answers as keripy's own methods, and the ones that fix it carry a test that fails once keripy's own method is fixed, which is the signal to delete the replacement.

## Where the decisions are recorded

Every design decision in heti, with the reasoning and the alternatives that were rejected, is recorded in [`this.i`](https://github.com/keri-foundation/heti/blob/main/this.i), a structured file at the root of the repository. Code comments and commit messages cite decisions there by id. It is written for people changing heti, not for people using it, so the reader-facing pages, including this one, state the decisions without citing it.

[The terminal's design](terminal.md) explains the choices behind `heti`, the terminal program.
