# Tutorial: one credential, from issue to revocation

This tutorial follows one credential through its whole life, entirely in Python. A club (the issuer) issues a membership credential to Ada (the holder), Ada shows it to a door (the verifier), and then the club revokes it. Along the way you create three lockboxes, stand up two witnesses, make an identifier for each party, introduce the parties to each other, and verify everything twice. Each step says what just happened in KERI terms and links to the [concepts page](concepts.md), which defines every term in a few sentences.

It takes about ten seconds to run and needs nothing but heti installed (see [Install heti](installing.md)) and the example schema at `docs/examples/schemas/membership.json`, which it reads from a heti checkout. If you installed heti without cloning it, copy the JSON from [Write a credential schema](guides/schemas.md#the-example-schema) into a file named `membership.json` and change the path in step 1.

The code blocks below are one script, in order. Step 1 opens `async def main()`, every later block is the body of that function and is indented accordingly, and the last block runs it. Paste them one after another into `tutorial.py` and run `python tutorial.py`. The test suite runs exactly these blocks and compares what they print with the output shown here, so they work as written.

## Step 1: three lockboxes

A [lockbox](concepts.md#lockbox) is a party's encrypted store of keys and credentials. Each party here gets its own, in a throwaway directory. In a real application each would live in a different process on a different machine; here they share one script so you can watch all three.

```python
import asyncio
import json
import tempfile

from heti.anchored.consume import saidify
from heti.anchored.produce import Lockbox, new_passcode, new_recovery_code
from heti.errors import BakoboError
from heti.testing import TemporaryWitnesses

SCHEMA_FILE = "docs/examples/schemas/membership.json"


async def main():
    home = tempfile.mkdtemp()
    issuing = Lockbox.create(path=f"{home}/issuer", passcode=new_passcode(),
                             recovery=new_recovery_code())
    holding = Lockbox.create(path=f"{home}/holder", passcode=new_passcode(),
                             recovery=new_recovery_code())
    verifying = Lockbox.create(path=f"{home}/verifier", passcode=new_passcode(),
                               recovery=new_recovery_code())
```

heti generates every passcode, because a passcode is a secret nobody chose: 21 random base64 characters, the format that keripy, the KERI library heti is built on, reads, and that keripy's `kli passcode generate` command makes. A real application keeps it in its secret store, since nothing opens the lockbox without it. The [recovery code](guides/lockbox-and-identifiers.md#create-a-lockbox) seals the keys each identifier will rotate to, and a real application keeps it apart from the lockbox and its backups. This script throws all three lockboxes away, so it keeps neither.

## Step 2: two witnesses

An identifier worth anything is backed by [witnesses](concepts.md#witness-and-receipt), servers that keep a copy of its key history and sign receipts for it. `TemporaryWitnesses` runs real keripy witnesses inside this process, over real HTTP.

```python
    witnesses = await TemporaryWitnesses(count=2).start()
```

These witnesses stop when the script ends, so they are for experiments and tests only. An identifier's witnesses are written into its key history permanently, and one designated against these can never be receipted again once they are gone. For anything you mean to keep, use witnesses somebody operates, and give their addresses to the lockbox the same way as in the next step.

## Step 3: learn where the witnesses are

`witnesses.oobis` holds one [OOBI](concepts.md#oobi) per witness: a URL saying where that witness can be reached. Resolving it tells a lockbox the witness's identifier and address, checked against what the witness itself signed. `learn_witness` returns the witness's identifier.

```python
    issuer_witnesses = [await issuing.learn_witness(oobi=oobi) for oobi in witnesses.oobis]
    holder_witnesses = [await holding.learn_witness(oobi=oobi) for oobi in witnesses.oobis]
    verifier_witnesses = [await verifying.learn_witness(oobi=oobi) for oobi in witnesses.oobis]
```

## Step 4: an identifier for each party

`mint` creates a [facet](concepts.md#facet): a new [transferable identifier](concepts.md#transferable-and-non-transferable) with its own keys and [key event log](concepts.md#key-event-log-kel). Its first event, the inception, names the witnesses and the [toad](concepts.md#toad), the number of witness receipts each event needs. `mint` returns once both witnesses have receipted the inception.

```python
    issuer = await issuing.mint(witnesses=issuer_witnesses, toad=2, alias="club")
    holder = await holding.mint(witnesses=holder_witnesses, toad=2, alias="ada")
    verifier = await verifying.mint(witnesses=verifier_witnesses, toad=2, alias="door")
    print("issuer at sequence number", issuer.key_state.sn,
          "with toad", issuer.key_state.witness_threshold)
```

```text
issuer at sequence number 0 with toad 2
```

The `alias` is a local nickname. Only this lockbox ever sees it. `issuer.aid` is the [identifier](concepts.md#identifier-aid) itself, and `issuer.key_state` is the key state anyone replaying its log would reach.

## Step 5: introduce the parties

Each party needs the key history of whoever will send it something. `Facet.oobis` lists the URLs where an identifier can be found, one per witness, and `add_other` resolves one: it fetches the key event log, replays and checks it, and records the identifier as a contact. The holder will receive from the issuer, and the verifier from both.

```python
    club = await holding.add_other(oobi=issuer.oobis[0], alias="club")
    await verifying.add_other(oobi=issuer.oobis[0], alias="club")
    await verifying.add_other(oobi=holder.oobis[0], alias="ada")
    print("the holder has confirmed who the club is:", club.confirmed)
```

```text
the holder has confirmed who the club is: False
```

`club` is an `OtherFacet`, and it starts unconfirmed. Resolving an OOBI proves that the key history is consistent, not who is behind it. Whether this identifier really is the club is something a person establishes outside heti, for example by reading the identifier aloud with the club's secretary on a call, then records with `club.confirm(ground="read aloud with the club secretary on a call, 9 October")`. `ground` is a sentence saying what the confirmation rests on, for people reading the record later. Confirming changes `club.confirmed` and what the terminal shows, and nothing heti verifies depends on it. Nothing in this tutorial depends on it.

## Step 6: learn the schema

A credential is issued under a [schema](concepts.md#schema), and every party must learn it before issuing or verifying under it. The example file has an empty `$id`, so the script computes its [SAID](concepts.md#said) first. [Write a credential schema](guides/schemas.md) explains each part of the schema.

```python
    with open(SCHEMA_FILE, encoding="utf-8") as file:
        raw = json.dumps(saidify(json.load(file), label="$id")).encode()
    schema = issuing.learn_schema(raw=raw)
    holding.learn_schema(raw=raw)
    verifying.learn_schema(raw=raw)
    print("schema", schema)
```

```text
schema EIHgp7gMUSL27iS8bBEy-Q1V8du1gC7q0sXRt7QNSvqx
```

The schema's name is a digest of its content, so every party that learns these bytes arrives at the same SAID, and a party handed different bytes would not.

## Step 7: issue a credential

Issuing builds the [ACDC](concepts.md#acdc), checks it against the schema, and records it as issued in a [registry](concepts.md#registry-and-tel) of its own: a transaction event log (TEL) where the club records whether this credential still stands, anchored in the club's key event log. Each credential gets its own registry, and its state is recorded blinded, so only someone given the matching disclosure can read it.

```python
    issued = await issuer.issue(
        schema=schema,
        issuee=holder.aid,
        attributes={"dt": "2026-10-09T12:00:00+00:00", "memberName": "Ada Lovelace",
                    "role": "secretary"},
    )
```

`issued` holds bytes: the credential (`issued.acdc`), the registry's TEL so far (`issued.chain`) and the club's key event log (`issued.kel`). `issued.said` is the credential's SAID. See [issuance and revocation](concepts.md#issuance-and-revocation).

## Step 8: grant it to the holder, who admits it

The club hands the credential over in an [IPEX grant](concepts.md#ipex-grant-and-admit), a message it signs. heti builds the grant and returns bytes; carrying them to the holder is your application's job. Here the script passes them straight across.

```python
    grant = issuer.grant(issuance=issued, recipient=holder.aid)
    received = await holder.admit(grant=grant, recency=60)
    print("the holder sees", received.verdict.state,
          "and the presenter was the club:", received.presenter == issuer.aid)
```

```text
the holder sees issued and the presenter was the club: True
```

Admitting is verifying. `admit` fetches the club's key event log from its witnesses, checks the credential, its schema and its TEL against it, checks the grant's signature against the club's current keys, and only then signs an admit receipt (`received.admit`, bytes the club can keep as evidence that Ada accepted the credential). heti has no call that reads an admit, and nothing requires you to send it back. The holder's lockbox keeps the credential; `holder.credentials()` lists it.

`recency=60` is required and has no default. It is how old, in seconds, heti's own view of the issuer's key history may be. See [recency](concepts.md#recency).

## Step 9: present it to the verifier

A [presentation](concepts.md#presentation) is the same exchange in the other direction: the holder grants what it holds to the verifier, and the verifier admits it. `received.blinders` are the disclosures that let the verifier read the registry's blinded state; the holder passes on the ones it was given.

```python
    presentation = holder.grant(acdc=received.acdc, tel=received.tel, recipient=verifier.aid,
                                blinders=received.blinders)
    presented = await verifier.admit(grant=presentation, recency=60)
    print("the verifier sees", presented.verdict.state,
          "and the presenter was Ada:", presented.presenter == holder.aid)
    print("the registry and the credential name each other:", presented.verdict.binding)
```

```text
the verifier sees issued and the presenter was Ada: True
the registry and the credential name each other: mutual
```

The verifier fetched both the club's and Ada's key histories from the witnesses itself. `presented.verdict` is an `AcdcVerdict`, a [verdict](concepts.md#verdict): it says the credential was issued under the named schema, by the club, and is recorded as `issued` at the head of the TEL Ada supplied. `presented.presenter` says Ada presented it, proven against her current keys. `admit` refuses, with `e.proof.presenter.f`, a credential that names an issuee when anyone other than that issuee or its issuer presents it, so you need not compare the two yourself. Neither says whether the club is entitled to make Ada a member; that judgement is your application's.

## Step 10: revoke, and what everyone then sees

The club revokes. That appends a revocation event to the registry's TEL and anchors it in the club's key event log.

```python
    revocation = await issuer.revoke(said=issued.said)

    try:
        await verifying.verify_acdc(acdc=presented.acdc, tel=presented.tel, recency=60,
                                    blinders=presented.blinders)
    except BakoboError as refusal:
        print("with the TEL it was shown, the verifier now refuses:", refusal.code)
    try:
        await holder.recheck(said=issued.said, recency=60)
    except BakoboError as refusal:
        print("nobody conveyed the revocation, so the holder's copy now refuses:", refusal.code)
    try:
        conveyed = issuer.grant(acdc=issued.acdc, tel=revocation.chain, recipient=verifier.aid)
        await verifier.admit(grant=conveyed, recency=60)
    except BakoboError as refusal:
        print("handed the grown chain by the club, the verifier refuses:", refusal.code)
```

```text
with the TEL it was shown, the verifier now refuses: e.input.missing.evidence.registry.f
nobody conveyed the revocation, so the holder's copy now refuses: e.input.missing.evidence.registry.f
handed the grown chain by the club, the verifier refuses: e.state.conflict.acdc.revoked.f
```

A verifier cannot be fooled by a TEL that stops short. heti fetches the club's key event log fresh, and that log now seals a registry event the TEL Ada presented does not contain. heti cannot tell from the seal alone whether that event is a revocation, so it refuses rather than call the credential issued. Ada's own `recheck` gets the same answer for the same reason. heti moves nothing between parties, so nobody has given her the grown chain.

`revocation.chain` is the grown TEL. Handed it by the club, the verifier refuses the credential as revoked by name, and that code ends in `f` because more evidence can never un-revoke it. A verifier that wants to learn of a revocation without waiting to be handed it reads the registry's state from somewhere the holder does not control. heti ships an Observer for that (`python -m heti.observer`, read through `Lockbox.verify_current_acdc`), which subscribes to a Registrar run on the issuer's behalf. heti does not include a Registrar and none is publicly available yet; [Issue, present and revoke credentials](guides/credentials.md) says what that means.

## Step 11: clean up, and run it

```python
    for box in (issuing, holding, verifying):
        box.close()
    await witnesses.stop()


asyncio.run(main())
```

The whole script runs under one `asyncio.run`. Lockboxes and witnesses also work as context managers (`with Lockbox.create(...) as box:` and `async with TemporaryWitnesses() as witnesses:`), which close them even when something raises; this tutorial closes them by hand only so that each step can stand in its own block.

## Where to go next

- [Concepts](concepts.md) defines every term used here.
- [How heti works](how-heti-works.md) explains why each step was needed.
- [The guides](README.md#guides) go further: [credentials](guides/credentials.md), [keeping and rotating identifiers](guides/lockbox-and-identifiers.md), [verifying signatures from identifiers that rotate](guides/verify-rotating-identifiers.md), [delegation](guides/delegation.md), [groups](guides/multisig.md) and [errors](guides/errors.md).
- [Write a credential schema](guides/schemas.md) explains how to write a schema of your own.
- `heti demo` runs the same story at a terminal, with a third party, and `heti` gives you an interactive session over a lockbox (see [Use the terminal](terminal.md)).
