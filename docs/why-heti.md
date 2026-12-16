# Why heti

heti's claim is that it makes keripy easy to use correctly. This page tests both halves of that claim. It does the [tutorial](tutorial.md)'s work twice, once with heti and once with keripy alone, and sets the two side by side, act by act. The test suite runs both versions, holds each to the output printed here, and counts their lines into the table below, so every number on this page is measured.

The short answer is that heti's version is about half the length of keripy's, which is a smaller gap than "a line instead of dozens". The larger difference is in what each version accepts. The keripy version issues, presents and revokes a credential, and after the club has revoked it, keripy still reports the credential as issued to the verifier and to Ada herself. heti refuses both.

## How the comparison was made

The keripy version is written the way an experienced keripy developer would write it, and as short as its authors could make it. It uses keripy's v2 ACDC machinery (`keri.acdc`), the layer heti is built on, so both versions issue the same kind of credential under the same [schema](examples/schemas/membership.json). It uses keripy's own scheduler, OOBI resolver and receipt collector. It makes the checks a keripy developer would normally make, which are validating the credential against its schema, reading the registry's state and noticing whether a grant was accepted, and no others. Where keripy has no counterpart for something heti does, the step says so.

Both versions stand up two witnesses with `heti.testing.TemporaryWitnesses`, which runs keripy's own witnesses in the same process. Witnesses are infrastructure on both sides, so that line is the same in each. Importing heti changes keripy, though: heti replaces five keripy functions when it loads ([`keripatch.py`](../src/heti/anchored/produce/keripatch.py)). So the suite runs the keripy version in a process of its own, with a stand-in for `TemporaryWitnesses` built from keripy alone ([`keripy_witnesses.py`](../tests/docs/keripy_witnesses.py)), and fails if any heti module was loaded. What the keripy version prints below is keripy's own behaviour.

A line is counted when it is neither blank nor a comment. Both versions are formatted the same way.

## The count

| Section | heti | keripy |
|---|---:|---:|
| Setup | 9 | 59 |
| 1. Three stores | 7 | 3 |
| 2. Two witnesses | 1 | 1 |
| 3. Learn where the witnesses are | 3 | 3 |
| 4. An identifier for each party | 5 | 6 |
| 5. Introduce the parties | 4 | 5 |
| 6. Learn the schema | 6 | 5 |
| 7. Issue a credential | 6 | 11 |
| 8. Grant it to the holder, who admits it | 4 | 7 |
| 9. Present it to the verifier | 6 | 9 |
| 10. Revoke, and what everyone then sees | 15 | 12 |
| 11. Clean up | 4 | 6 |
| Total | 70 | 127 |

Almost all of the keripy version's extra length is in its setup. Seven helper functions, 46 lines, pump keripy's scheduler from asyncio, resolve an OOBI, collect witness receipts, anchor registry events in the issuer's key event log, and build and take apart an IPEX grant. Once those exist, each act is within a few lines of heti's. Any application on keripy writes some version of those helpers, and getting several of them right meant reading keripy's own tests rather than its documentation. Those tests are where you learn which parser version takes a grant apart, how to rebuild a disclosure from what a grant carries, that a registry's inception must be anchored and receipted before an issuance can be staged on it, and that fetching an identifier's key history again means first deleting the record of having resolved its OOBI.

## Setup

heti needs its imports and nothing else.

```python heti
import asyncio
import json
import tempfile

from heti.anchored.consume import saidify
from heti.anchored.produce import Lockbox, new_passcode, new_recovery_code
from heti.errors import BakoboError
from heti.testing import TemporaryWitnesses

SCHEMA_FILE = "docs/examples/schemas/membership.json"


async def main():
```

keripy needs its imports and the helpers. `run` drives a set of keripy Doers from asyncio until a condition holds, because keripy schedules its work with hio's Doist and the witnesses here share the event loop. `resolve` resolves an OOBI and waits for the result. `receipt` sends an identifier's latest event to its witnesses and waits for their receipts. `oobi` builds the address another party resolves to find an identifier. `anchor` seals registry events in the issuer's key event log, gets that event receipted and tells the registry. `grant` builds an IPEX grant and the TEL that travels beside it. `take` is the receiving side: it takes in the TEL, hands the grant to keripy's IPEX handler, takes the credential and its disclosure back out of the grant, validates the credential against its schema and reads the registry's state.

```python keripy
import asyncio
import json

from hio.base import doing
from keri import Vrsn_2_0
from keri.acdc import Regery, acdcmap, ipexing, loadHandlers, regeventing
from keri.app import agenting, habbing, notifying, oobiing, organizing
from keri.core import BlindState, Blinder, Noncer, Parser, Salter, Schemer, messagize
from keri.db import basing
from keri.help import nowIso8601
from keri.peer import Exchanger

from heti.testing import TemporaryWitnesses

SCHEMA_FILE = "docs/examples/schemas/membership.json"


async def run(doers, until):
    doist = doing.Doist(tock=0.03125, real=True, doers=doers)
    doist.enter()
    while not until():
        doist.recur()
        await asyncio.sleep(doist.tock)
    doist.exit()


async def resolve(hby, url, alias=None):
    hby.db.roobi.rem(keys=(url,))
    hby.db.oobis.pin(keys=(url,), val=basing.OobiRecord(date=nowIso8601(), oobialias=alias))
    await run(oobiing.Oobiery(hby=hby).doers, until=lambda: hby.db.roobi.get(keys=(url,)))
    return hby.db.roobi.get(keys=(url,)).cid


async def receipt(hby, hab):
    receiptor = agenting.Receiptor(hby=hby)
    receiptor.msgs.push(dict(pre=hab.pre))
    await run([receiptor], until=lambda: receiptor.cues)


def oobi(hab):
    wit = hab.kever.wits[0]
    url = hab.fetchUrls(eid=wit, scheme="http")["http"]
    return f"{url.rstrip('/')}/oobi/{hab.pre}/witness/{wit}"


async def anchor(hby, hab, registry, *events):
    hab.interact(data=[dict(i=registry.regk, s=event.sad["n"], d=event.said) for event in events])
    await receipt(hby, hab)
    for event in events:
        registry.anchorMsg(event.said)


def grant(hab, recipient, acdc, blinder, regery):
    exn, atc = ipexing.grant(hab=hab, recp=recipient, message="",
                             origin=messagize(serder=acdc, bonds=[blinder.data], framed=False,
                                              gvrsn=Vrsn_2_0))
    return bytes(exn.raw) + bytes(atc), list(regery.store.cloneTelIter(acdc.sad["rd"]))


def take(hby, regery, granted, tel):
    rever = regeventing.Rever(reger=regery.baser, db=hby.db)
    for event in tel:
        rever.processEvent(event)
    exchanger = Exchanger(hby=hby, handlers=[])
    loadHandlers(hby=hby, exc=exchanger, notifier=notifying.Notifier(hby=hby), rgy=regery)
    Parser(exc=exchanger).parse(ims=bytearray(granted), framed=False)
    message = Parser(version=Vrsn_2_0).parse(ims=bytearray(granted), framed=False,
                                             processive=False)[0]
    exn, nest = message.serder, message.nests[0]
    acdc = nest.serder
    blinder = Blinder(clan=BlindState, qb64=b"".join(part.qb64b for part in nest.bsqs[0]))
    hby.db.schema.get(keys=(acdc.sad["s"],)).verify(raw=acdc.raw)
    record = regeventing.vet(tel[0], tel[1:], db=hby.db, acdc=acdc, blinder=blinder)
    accepted = hby.db.exns.get(keys=(exn.said,)) is not None
    return exn, acdc, blinder, record, accepted


async def main():
```

## 1. Three stores

Each party gets its own encrypted store: a heti [lockbox](concepts.md#lockbox) or a keripy Habery. heti also generates a recovery code for each, which seals the keys every identifier will rotate to. keripy has no counterpart, so its stores keep those keys under the passcode alone (see [what the keripy version accepts](#what-the-keripy-version-accepts)).

```python heti
    home = tempfile.mkdtemp()
    issuing = Lockbox.create(path=f"{home}/issuer", passcode=new_passcode(),
                             recovery=new_recovery_code())
    holding = Lockbox.create(path=f"{home}/holder", passcode=new_passcode(),
                             recovery=new_recovery_code())
    verifying = Lockbox.create(path=f"{home}/verifier", passcode=new_passcode(),
                               recovery=new_recovery_code())
```

```python keripy
    issuing = habbing.Habery(name="issuer", temp=True, bran=Salter().qb64[2:23])
    holding = habbing.Habery(name="holder", temp=True, bran=Salter().qb64[2:23])
    verifying = habbing.Habery(name="verifier", temp=True, bran=Salter().qb64[2:23])
```

## 2. Two witnesses

```python heti
    witnesses = await TemporaryWitnesses(count=2).start()
```

```python keripy
    witnesses = await TemporaryWitnesses(count=2).start()
```

## 3. Learn where the witnesses are

```python heti
    issuer_witnesses = [await issuing.learn_witness(oobi=oobi) for oobi in witnesses.oobis]
    holder_witnesses = [await holding.learn_witness(oobi=oobi) for oobi in witnesses.oobis]
    verifier_witnesses = [await verifying.learn_witness(oobi=oobi) for oobi in witnesses.oobis]
```

```python keripy
    issuer_witnesses = [await resolve(issuing, url) for url in witnesses.oobis]
    holder_witnesses = [await resolve(holding, url) for url in witnesses.oobis]
    verifier_witnesses = [await resolve(verifying, url) for url in witnesses.oobis]
```

## 4. An identifier for each party

heti's `mint` returns once the witnesses have receipted the inception, and raises a retryable error if fewer than the toad do. keripy makes the identifier in one call and collects receipts in a second. Its `Receiptor` asks each witness in turn and keeps whatever receipts come back, with no threshold, and it waits on a witness that does not answer for as long as that takes.

```python heti
    issuer = await issuing.mint(witnesses=issuer_witnesses, toad=2, alias="club")
    holder = await holding.mint(witnesses=holder_witnesses, toad=2, alias="ada")
    verifier = await verifying.mint(witnesses=verifier_witnesses, toad=2, alias="door")
    print("issuer at sequence number", issuer.key_state.sn,
          "with toad", issuer.key_state.witness_threshold)
```

```python keripy
    issuer = issuing.makeHab(name="club", wits=issuer_witnesses, toad=2)
    holder = holding.makeHab(name="ada", wits=holder_witnesses, toad=2)
    verifier = verifying.makeHab(name="door", wits=verifier_witnesses, toad=2)
    for hby, hab in ((issuing, issuer), (holding, holder), (verifying, verifier)):
        await receipt(hby, hab)
    print("issuer at sequence number", issuer.kever.sn, "with toad", issuer.kever.toader.num)
```

```text both
issuer at sequence number 0 with toad 2
```

## 5. Introduce the parties

Each side resolves the other parties' OOBIs and records an alias. heti also marks each contact unconfirmed (`club.confirmed` is `False`) until a person says who is behind it, because resolving an OOBI proves a key history and not an identity. keripy has no counterpart. Both versions print the alias here so that their output compares.

```python heti
    club = await holding.add_other(oobi=issuer.oobis[0], alias="club")
    await verifying.add_other(oobi=issuer.oobis[0], alias="club")
    await verifying.add_other(oobi=holder.oobis[0], alias="ada")
    print("the holder knows the club as:", club.alias)
```

```python keripy
    await resolve(holding, oobi(issuer), alias="club")
    await resolve(verifying, oobi(issuer), alias="club")
    await resolve(verifying, oobi(holder), alias="ada")
    print("the holder knows the club as:",
          organizing.Organizer(hby=holding).get(issuer.pre)["alias"])
```

```text both
the holder knows the club as: club
```

## 6. Learn the schema

```python heti
    with open(SCHEMA_FILE, encoding="utf-8") as file:
        raw = json.dumps(saidify(json.load(file), label="$id")).encode()
    schema = issuing.learn_schema(raw=raw)
    holding.learn_schema(raw=raw)
    verifying.learn_schema(raw=raw)
    print("schema", schema)
```

```python keripy
    with open(SCHEMA_FILE, encoding="utf-8") as file:
        schemer = Schemer(sed=json.load(file))
    for hby in (issuing, holding, verifying):
        hby.db.schema.pin(keys=(schemer.said,), val=schemer)
    print("schema", schemer.said)
```

```text both
schema EIHgp7gMUSL27iS8bBEy-Q1V8du1gC7q0sXRt7QNSvqx
```

## 7. Issue a credential

Both versions give the credential a [registry](concepts.md#registry-and-tel) of its own with blinded state. heti makes the registry, builds the credential, checks it against the schema, and anchors the registry's inception and the issuance in one event of the club's key event log. keripy will not stage an issuance until the registry's inception is anchored and receipted, so it takes two anchoring events. The registry's salt is what the club needs to revoke later. heti keeps it in the lockbox, encrypted; keripy has nowhere to keep it, so here it is a variable, and an application would have to store it itself.

```python heti
    issued = await issuer.issue(
        schema=schema,
        issuee=holder.aid,
        attributes={"dt": "2026-10-09T12:00:00+00:00", "memberName": "Ada Lovelace",
                    "role": "secretary"},
    )
```

```python keripy
    issuer_registries = Regery(hby=issuing, name="issuer", temp=True)
    registry = issuer_registries.makeRegistry(name="membership", prefix=issuer.pre)
    await anchor(issuing, issuer, registry, issuer_registries.store.event(registry.regk))
    acdc = acdcmap(israid=issuer.pre, uuid=Noncer().qb64, regid=registry.regk,
                   schema=schemer.said, iseaid=holder.pre,
                   attribute=dict(d="", u=Noncer().qb64, dt="2026-10-09T12:00:00+00:00",
                                  memberName="Ada Lovelace", role="secretary"))
    schemer.verify(raw=acdc.raw)
    salt = Salter().qb64
    blinder, issued = registry.blind(acdc=acdc, state="issued", salt=salt)
    await anchor(issuing, issuer, registry, issued)
```

## 8. Grant it to the holder, who admits it

heti's `admit` fetches the club's key history from its witnesses, verifies the credential, its schema, its TEL and the grant's signature, and only then signs an admit. keripy's IPEX handler verifies the grant's signature and the registry binding the grant discloses, then stores the grant whatever state that binding reports. The rest is the caller's. The keripy version fetches the key history again before handing over the grant, and `take` validates the schema, raising if the credential breaks it, and reads the registry state. It returns that state rather than acting on it, so the admit is signed whatever the state is.

```python heti
    grant = issuer.grant(issuance=issued, recipient=holder.aid)
    received = await holder.admit(grant=grant, recency=60)
    print("the holder sees", received.verdict.state,
          "and the presenter was the club:", received.presenter == issuer.aid)
```

```python keripy
    granted, tel = grant(issuer, holder.pre, acdc, blinder, issuer_registries)
    holder_registries = Regery(hby=holding, name="holder", temp=True)
    await resolve(holding, oobi(issuer))
    exn, received, disclosed, verdict, accepted = take(holding, holder_registries, granted, tel)
    admit, admit_atc = ipexing.admit(hab=holder, message="", grant=exn)
    print("the holder sees", verdict.state,
          "and the presenter was the club:", accepted and exn.pre == issuer.pre)
```

```text both
the holder sees issued and the presenter was the club: True
```

## 9. Present it to the verifier

```python heti
    presentation = holder.grant(acdc=received.acdc, tel=received.tel, recipient=verifier.aid,
                                blinders=received.blinders)
    presented = await verifier.admit(grant=presentation, recency=60)
    print("the verifier sees", presented.verdict.state,
          "and the presenter was Ada:", presented.presenter == holder.aid)
    print("the registry and the credential name each other:", presented.verdict.binding)
```

```python keripy
    presentation, shown = grant(holder, verifier.pre, received, disclosed, holder_registries)
    verifier_registries = Regery(hby=verifying, name="verifier", temp=True)
    await resolve(verifying, oobi(issuer))
    await resolve(verifying, oobi(holder))
    exn, presented, proof, verdict, accepted = take(verifying, verifier_registries,
                                                    presentation, shown)
    print("the verifier sees", verdict.state,
          "and the presenter was Ada:", accepted and exn.pre == holder.pre)
    print("the registry and the credential name each other:", verdict.binding)
```

```text both
the verifier sees issued and the presenter was Ada: True
the registry and the credential name each other: mutual
```

## 10. Revoke, and what everyone then sees

This is where the two versions part. Each side asks the same three questions after the club revokes: what the verifier makes of the TEL Ada showed it, what Ada's own copy says, and what the verifier makes of a grant from the club carrying the grown TEL. Both versions fetch the club's key history afresh first, and it now seals the revocation.

```python heti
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

```text heti
with the TEL it was shown, the verifier now refuses: e.input.missing.evidence.registry.f
nobody conveyed the revocation, so the holder's copy now refuses: e.input.missing.evidence.registry.f
handed the grown chain by the club, the verifier refuses: e.state.conflict.acdc.revoked.f
```

```python keripy
    revoker, revoked = registry.blind(acdc=acdc, state="revoked", salt=salt)
    await anchor(issuing, issuer, registry, revoked)

    await resolve(verifying, oobi(issuer))
    verdict = regeventing.vet(shown[0], shown[1:], db=verifying.db, acdc=presented, blinder=proof)
    print("with the TEL it was shown, the verifier now sees:", verdict.state)
    await resolve(holding, oobi(issuer))
    verdict = regeventing.vet(tel[0], tel[1:], db=holding.db, acdc=received, blinder=disclosed)
    print("nobody conveyed the revocation, so the holder's copy now sees:", verdict.state)
    conveyed, grown = grant(issuer, verifier.pre, acdc, revoker, issuer_registries)
    exn, _, _, verdict, accepted = take(verifying, verifier_registries, conveyed, grown)
    print("handed the grown chain by the club, the verifier sees:", verdict.state,
          "and its exchanger accepted the grant:", accepted)
```

```text keripy
with the TEL it was shown, the verifier now sees: issued
nobody conveyed the revocation, so the holder's copy now sees: issued
handed the grown chain by the club, the verifier sees: revoked and its exchanger accepted the grant: True
```

The first two lines are the difference that matters. The club's key event log now seals a registry event that the TEL Ada presented does not contain. heti notices the gap and refuses, because it cannot tell from the seal alone that the missing event is not a revocation. keripy's `vet` judges the TEL it was handed and nothing else, so a holder who stops presenting the TEL at the issuance keeps a credential the issuer has revoked. keripy does expose the seals in an issuer's key event log, so an application could make the check heti makes; no keripy call makes it for you, and this version does not. On the third line keripy does read the revocation. Its IPEX handler still stores the grant and sends a notification, though, and an application that acts on that notification without reading the state for itself takes in a revoked credential.

## 11. Clean up

```python heti
    for box in (issuing, holding, verifying):
        box.close()
    await witnesses.stop()


asyncio.run(main())
```

```python keripy
    for regery in (issuer_registries, holder_registries, verifier_registries):
        regery.close()
    for hby in (issuing, holding, verifying):
        hby.close()
    await witnesses.stop()


asyncio.run(main())
```

## What the keripy version accepts

Step 10 shows the largest gap. These are the others the suite measures, in [`test_why_heti.py`](../tests/docs/test_why_heti.py), with keripy running alone as above.

- A credential that breaks its schema. keripy's `Schemer.verify` refuses a credential whose `role` is not one the schema allows, but only when the caller calls it, as the keripy version's `take` does. keripy's IPEX handler stores a grant of that credential and sends a notification without checking the schema. heti checks the schema on every issue and every admit.
- A next key anyone with the passcode can read. KERI's pre-rotation protects an identifier only if the key committed for its next rotation is somewhere a thief of the current key did not reach. A keripy Habery keeps that next private key in its keystore under the same passcode as the current one, so whoever holds the store and its passcode can rotate the identifier away from its controller. heti seals next keys under a [recovery code](guide.md#your-lockbox-its-backup-and-its-recovery-code) kept apart from the lockbox.
- A view of the issuer of any age. keripy's `regeventing.vet` "fetches nothing" and concludes from whatever the caller has loaded ([`regeventing.py`](https://github.com/bakobo/keripy/blob/a9ce456c495abe727f9670eeba270d876016fbf2/src/keri/acdc/regeventing.py#L14-L16)), and keripy records nothing about when the caller last looked. heti requires a [recency](concepts.md#recency) on every call that verifies a credential against its registry.
- Failures that do not raise. keripy's `Parser` drops a message that fails verification, or records it in a `faults` list if the caller passes one, so the keripy version learns whether a grant was accepted by looking it up afterwards. Every heti verification that fails raises a `BakoboError` with a stable code.

## What this comparison does not show

The keripy version's stores are temporary and heti's are on disk; persistent Haberies would add a directory argument to each of the three lines in step 1. The keripy version omits the timeouts, retries and partial-receipt handling that heti does for you, and it has no way to ask whether an identifier on the other side is a test one, as heti's witness declarations allow. None of those are counted against it.

It is also one attempt at keripy. If you can make it shorter without dropping a check it makes, the comparison should say so, and an issue on this repository is the way to tell us.
