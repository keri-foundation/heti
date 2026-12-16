# Choose witnesses

Every identifier you create with `Lockbox.mint` names its witnesses, and they are written into its key history. Choosing them is a decision heti cannot make for you, and it is harder to undo than most: replacing a witness takes a rotation of every identifier that names it. This page says what witnesses do for you, what to look for in one, how many to name, and how to run one yourself to get started.

## What a witness does for you

A witness is a service that keeps a copy of your identifier's key history and signs a receipt for each event it accepts. When a verifier wants your history, it asks your witnesses for it rather than asking you. [How heti works](../how-heti-works.md#witnesses-keep-the-history-honest) explains why that matters: a signer could otherwise show different verifiers different histories, or hide a rotation from some of them. Witnesses make that hard, because each keeps the one history it accepted, and they cannot all be persuaded to keep different ones without someone noticing.

That protection depends entirely on who runs the witnesses. Three witnesses run by one operator on one host protect you from nothing that operator chooses to do, and fail together when the host does. heti counts witnesses; it cannot see who is behind them.

## What to look for

heti has no list of recommended witnesses and does not ship a witness service. The questions worth asking of each one you consider are these:

- Who operates it, and are they independent of the operators of your other witnesses: a different organization, ideally on a different hosting provider? Independence is the whole of the protection, so it is the first thing to check.
- Will it still be there in a few years? Your identifier names the witness for as long as you keep it, and a witness that disappears leaves you a rotation to perform on every identifier that names it.
- How reachable is it? Its address does not need to be secret, but it has to be one your verifiers can reach. A witness on a private network works only for verifiers on that network.
- Does it speak the KERI protocol the way keripy does? heti uses witnesses through keripy's own HTTP interface, so a witness that keripy can use, heti can.
- What will it learn? A witness sees every event in your identifier's history, which is public by design, and it may see who asks for that history.

A witness you run yourself answers the first question badly, by definition. Running one of your witnesses yourself is reasonable; running all of them is equivalent to having none, as far as the protection goes.

## How many, and the threshold

`mint` takes the list of witnesses and a threshold, `toad`, which is how many of them must receipt each event before heti treats it as published. A verifier that checks your history also checks that each event carries that many receipts.

The threshold trades availability against safety. With three witnesses and `toad=3`, losing any one stops you rotating or publishing until it comes back. With `toad=1`, one witness can accept an event the other two never see. keripy, the KERI library heti is built on, has a function for choosing it, `keri.core.eventing.ample(n)`. Given `n` witnesses, it returns the smallest threshold that still lets the witnesses agree on one history when some of them are faulty, which may mean down, or lying. Its rule is the usual one for agreement with faulty participants: to tolerate `f` faulty witnesses you need at least `3f + 1` of them, and a threshold of at least `(n + f + 1) / 2`. For 3, 4, 5 and 6 witnesses it suggests thresholds of 3, 3, 4 and 4. So tolerating even one dishonest witness takes four witnesses and a threshold of three.

Most of heti's own examples use two of three. That tolerates one witness being down, not one being dishonest.

An identifier with no witnesses at all, `mint(witnesses=[])`, is valid and verifiable, and it relies on whoever holds its history to show it honestly. It suits a test or an identifier that never leaves one organization.

## A starting point: keripy's own witness

keripy, the KERI library heti is built on, includes a witness, and it is installed with heti. It is the one witness guaranteed to work with heti, so it is the right place to start.

For local development, `kli witness demo` starts six witnesses on your machine, listening for HTTP on ports 5642 to 5647. Their identifiers are fixed, so you can write their addresses into a configuration file once:

```text
http://127.0.0.1:5642/oobi/BBilc4-L3tFUnfM_wJr4S4OJanAv_VmF_dJNN6vkf2Ha/controller
http://127.0.0.1:5643/oobi/BLskRTInXnMxWaGqcpSyMgo0nYbalW99cGZESrz3zapM/controller
http://127.0.0.1:5644/oobi/BIKKuvBwpmDVA4Ds-EpL5bt9OqPzWPja2LigFYZN2YfX/controller
```

Each line is the witness's [OOBI](../concepts.md#oobi): a URL that serves the witness's own identifier and address, which is how a lockbox learns where to reach it.

For a witness that others will rely on, `kli witness start` runs one witness with its own encrypted keystore. Make the keystore once, then start the witness with the same passcode, which keripy does not store:

```sh
kli init --name my-witness --passcode "$WITNESS_PASSCODE"
kli witness start --name my-witness --alias my-witness --passcode "$WITNESS_PASSCODE" -H 5631 -T 5632
```

The passcode is 21 characters, in the same format heti's `new_passcode()` produces. `-H` is the HTTP port heti talks to, and `-T` is a TCP port keripy opens as well. `http://<host>:5631/oobi` then serves the witness's first key event, whose `i` field is the witness's identifier, and `http://<host>:5631/oobi/<identifier>/controller` is the OOBI to give the people who will name it. `kli witness start --help` lists the other options, including TLS.

That gets a witness running. It still has to run somewhere that stays up, operated by someone your verifiers trust to keep it running, and no command does that part for you.

`TemporaryWitnesses` from `heti.testing`, which the guides use, runs keripy's witness inside your Python process and throws it away afterwards. It is for tests only.

## Using witnesses from heti

A lockbox has to learn each witness's address before it will name it in an identifier:

```py
known = [await box.learn_witness(oobi=oobi) for oobi in oobis]
facet = await box.mint(witnesses=known, toad=2, alias="ours")
```

`learn_witness` fetches the OOBI and returns the witness's identifier. Naming a witness whose address the lockbox has not learned raises `e.state.missing.endpoint.f`, because an identifier whose witness cannot be reached would be published nowhere.

The addresses you learn come from other people: the OOBIs you configure, and the addresses witnesses and contacts report about themselves. An application running somewhere that matters should limit which addresses heti will send requests to, so that a hostile address cannot point it at a service on your own network. [Deploy heti](deploying.md#limit-where-heti-connects) covers the `egress=` argument that does that.

The terminal, `heti`, reads its default witnesses from a configuration file instead; see [Use the terminal](../terminal.md).

## Changing witnesses later

`OwnFacet.rotate` takes `cuts=`, the witnesses to drop, `adds=`, the ones to add, and a new `toad=`. Learn each new witness's address before rotating to it. Every identifier that names a witness has to rotate separately to stop naming it, which is the cost of choosing a witness that does not last.

A [delegated identifier](delegation.md) has one more limit. Its delegator's lockbox refuses to approve a rotation that replaces as many witnesses as the old threshold, raising `e.state.conflict.witness-change.f`, because someone who had stolen the identifier's next keys would rotate in exactly that way, to witnesses they control. Change a delegated identifier's witnesses a few at a time.
