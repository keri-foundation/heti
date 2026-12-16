# Issue, present and revoke credentials

<!-- runs: tests/docs/test_runnable_pages.py -->

The [tutorial](../tutorial.md) follows one credential from issue to revocation. This guide covers the choices the tutorial does not stop for: what a holder keeps, how a holder presents less than the whole credential, how a party refuses one, how to check a credential handed to you as bytes, how to issue one that can never be revoked, and how a verifier can learn of a revocation that nobody told it about.

It assumes you know what an [ACDC](../concepts.md#acdc), a [registry](../concepts.md#registry-and-tel), a [grant and an admit](../concepts.md#ipex-grant-and-admit) are. If not, [How heti works](../how-heti-works.md#credentials) introduces them in a few paragraphs.

The code blocks are one script, in order, and the test suite runs it from the root of a heti checkout, where it reads the example schema at `docs/examples/schemas/membership.json`. Without a checkout, copy the JSON from [Write a credential schema](schemas.md#the-example-schema) into a file and change `SCHEMA_FILE`.

## Setting up three parties

This part is the same as the tutorial's first six steps, condensed: three lockboxes, two witnesses, an identifier each, introductions and a schema. The tutorial explains each line.

```python
import asyncio
import json
import tempfile

from heti.anchored.consume import saidify
from heti.anchored.produce import HELD, Lockbox, disclose, new_passcode, new_recovery_code
from heti.errors import BakoboError
from heti.testing import TemporaryWitnesses

SCHEMA_FILE = "docs/examples/schemas/membership.json"
MEMBER = {"dt": "2026-10-09T12:00:00+00:00", "memberName": "Ada Lovelace", "role": "secretary"}


async def party(home, name, witnesses):
    box = Lockbox.create(path=f"{home}/{name}", passcode=new_passcode(),
                         recovery=new_recovery_code())
    known = [await box.learn_witness(oobi=oobi) for oobi in witnesses.oobis]
    return box, await box.mint(witnesses=known, toad=2, alias=name)


async def main():
    home = tempfile.mkdtemp()
    witnesses = await TemporaryWitnesses(count=2).start()
    issuing, issuer = await party(home, "club", witnesses)
    holding, holder = await party(home, "ada", witnesses)
    verifying, verifier = await party(home, "door", witnesses)
    await holding.add_other(oobi=issuer.oobis[0], alias="club")
    await verifying.add_other(oobi=issuer.oobis[0], alias="club")
    await verifying.add_other(oobi=holder.oobis[0], alias="ada")

    with open(SCHEMA_FILE, encoding="utf-8") as file:
        raw = json.dumps(saidify(json.load(file), label="$id")).encode()
    schema = issuing.learn_schema(raw=raw)
    holding.learn_schema(raw=raw)
    verifying.learn_schema(raw=raw)
```

## Issue, grant and admit

```python
    issued = await issuer.issue(schema=schema, issuee=holder.aid, attributes=MEMBER)
    received = await holder.admit(grant=issuer.grant(issuance=issued, recipient=holder.aid),
                                  recency=60)
    print("Ada admitted it, and it stands:", received.verdict.state)
```

```text
Ada admitted it, and it stands: issued
```

`issue` builds the credential, checks it against the schema before anything is written, gives it a registry of its own, and records it as issued there. It returns an `Issuance` holding bytes: the credential, the registry's history and the issuer's key history. `grant` wraps them in a signed message for the holder, and `admit` checks all of it and signs a receipt.

`recency` is required everywhere a registry is read, and has no default. It is how old, in seconds, heti's own view of the issuer's key history may be. heti fetches the history again if its view is older than that. See [recency](../concepts.md#recency).

`issue` takes more than this script uses. `edge=` links the credential to other credentials, which a verifier then checks too, through `verify_acdc(far=...)`. `rules=` attaches a rules section, which heti carries and never interprets. `aggregate=` replaces `attributes=` with a list of separately disclosable claim blocks, described under [present less than the whole credential](#present-less-than-the-whole-credential). The [API reference](../reference/api.md#ownfacet) has the rest.

## What the holder keeps

The holder's lockbox keeps every credential it admits, and `credentials()` lists them:

```python
    (kept,) = holder.credentials(role=HELD)
    print("Ada holds a credential from the club:", kept.issuer == issuer.aid)
    print("its claims:", dict(kept.attributes))
    print("issued at:", kept.issued_at)
```

```text
Ada holds a credential from the club: True
its claims: {'memberName': 'Ada Lovelace', 'role': 'secretary'}
issued at: 2026-10-09T12:00:00+00:00
```

An entry says what was issued and keeps the bytes needed to present it again. It does not say whether the credential still stands, because that can change at any moment without the holder being told. `holder.recheck(said=..., recency=...)` asks afresh. `forget(said=...)` drops the local copy; it revokes nothing.

## Present less than the whole credential

A holder often needs to prove one thing without showing the rest. `disclose` makes a smaller copy of a credential the holder already has, with chosen parts replaced by their digests. The credential's [SAID](../concepts.md#said) does not change, so the issuer's anchor and the registry still stand behind the smaller copy, and a verifier checks it the same way.

How much can be hidden depends on the credential. Hiding the whole attribute section of Ada's membership is too much:

```python
    smaller = disclose(acdc=received.acdc, conceal=("a",))
    try:
        await verifier.admit(grant=holder.grant(acdc=smaller, tel=received.tel,
                                                recipient=verifier.aid,
                                                blinders=received.blinders), recency=60)
    except BakoboError as refusal:
        print("with every claim hidden, Ada's identifier too:", refusal.code)
```

```text
with every claim hidden, Ada's identifier too: e.input.missing.issuee.f
```

The attribute section is where the credential names Ada as its holder. With it hidden, the door cannot tell a credential issued to Ada from one issued to nobody in particular, which anyone may present, so heti refuses.

`conceal` takes paths into the credential: `"a"` is the whole attribute section, and `"a/<label>"` is one nested block inside it. Hiding a nested block leaves the holder visible. The example schema has no nested blocks, only plain fields, so there is nothing smaller to hide in this credential; a schema decides which parts can be hidden, because it must accept each part either written out or as a digest.

A credential issued with `aggregate=` instead of `attributes=` is built for this. Its claims are separate blocks, every block except the holder's is withheld by default, and `disclose(acdc=..., reveal=(2,))` reveals the blocks named by position. A verifier reads what was disclosed in `verdict.claims`.

Whatever is hidden, the holder still passes the full registry history and the disclosures it was given, `received.tel` and `received.blinders`, because the verifier needs those to read the registry's blinded state. The whole credential, presented, looks like this:

```python
    presentation = holder.grant(acdc=received.acdc, tel=received.tel, recipient=verifier.aid,
                                blinders=received.blinders)
    presented = await verifier.admit(grant=presentation, recency=60)
    print("the door sees a credential that stands:", presented.verdict.state)
    print("presented by Ada:", presented.presenter == holder.aid)
```

```text
the door sees a credential that stands: issued
presented by Ada: True
```

## Refuse a grant

heti decides whether a credential checks out. Whether you want it is your decision, and heti has no hook for that policy. When you decide not to accept a grant, `spurn` makes a signed refusal to send back:

```python
    refusal = verifier.spurn(grant=presentation, message="members only on Tuesdays")
    print("a refusal is", type(refusal).__name__, "to carry back to Ada")
```

```text
a refusal is bytes to carry back to Ada
```

A spurn asserts nothing about whether the grant was valid. It does not check the grant at all, so a forged grant and a sound one are refused the same way.

## Check a credential handed to you as bytes

A credential does not have to arrive in a grant. If your application receives the credential and its registry history some other way, `verify_acdc` checks them, fetching the issuer's key history itself:

```python
    verdict = await verifying.verify_acdc(acdc=received.acdc, tel=received.tel, recency=60,
                                          blinders=received.blinders)
    print("checked as bytes:", verdict.state, "under the schema:", verdict.schema == schema)
```

```text
checked as bytes: issued under the schema: True
```

The verdict says what the credential is and how its registry stands. Unlike `admit`, it says nothing about who presented it, because bytes have no presenter. The issuer must already be a contact of this lockbox, or `verify_acdc` raises `e.state.missing.kel.r`; the schema must already be learned, or it raises `e.state.missing.schema.f`.

## Issue a credential that cannot be revoked

`issue_direct` issues a credential with no registry: the issuer seals the credential's SAID straight into its own key history. With no registry there is nothing to revoke, which suits claims that should stand for good, such as a record of something that happened.

By default heti issues and accepts such a credential only under a schema that forbids a registry. The example schema allows one (it lists `rd`, the field naming the registry), so the script makes a copy without it:

```python
    with open(SCHEMA_FILE, encoding="utf-8") as file:
        permanent = json.load(file)
    del permanent["properties"]["rd"]
    permanent["title"] = "Club Founding Membership"
    raw = json.dumps(saidify(permanent, label="$id")).encode()
    founding = issuing.learn_schema(raw=raw)
    holding.learn_schema(raw=raw)

    direct = await issuer.issue_direct(schema=founding, issuee=holder.aid, attributes=MEMBER)
    received = await holder.admit(grant=issuer.grant(issuance=direct, recipient=holder.aid),
                                  recency=60)
    print("with no registry, it is:", received.verdict.state)
    try:
        await issuer.revoke(said=direct.said)
    except BakoboError as refusal:
        print("and revoking it is refused:", refusal.code)
```

```text
with no registry, it is: anchored
and revoking it is refused: e.input.missing.registry.f
```

The rule exists because a credential whose schema allows a registry, but which arrives without one, is ambiguous: a verifier cannot tell a permanent credential from a revocable one whose registry was left out. If you must work with schemas that predate the rule, both `issue_direct` and `verify_acdc` take `strict_direct=False`.

## Revoke, and how a verifier finds out

```python
    revocation = await issuer.revoke(said=issued.said)
    try:
        await verifying.verify_acdc(acdc=issued.acdc, tel=revocation.chain, recency=60,
                                    blinders=received.blinders)
    except BakoboError as refusal:
        print("given the grown registry, the door refuses:", refusal.code)

    for box in (issuing, holding, verifying):
        box.close()
    await witnesses.stop()


asyncio.run(main())
```

```text
given the grown registry, the door refuses: e.input.missing.blinder.f
```

Revoking appends an event to the credential's registry and anchors it in the issuer's key history. Nobody is told. heti moves nothing between parties, so it is up to the issuer to convey `revocation.chain`, the registry's history now including the revocation, or up to the verifier to go and look.

The refusal here is about the registry's blinded state. Each update to a registry needs its own disclosure before anyone can read it, and the door holds only the one for the issuance, so heti refuses rather than guess what the newer event says. The [tutorial](../tutorial.md#step-10-revoke-and-what-everyone-then-sees) shows the other outcomes: a verifier shown an old registry history refuses with `e.input.missing.evidence.registry.f`, because the issuer's key history seals an event that history does not contain, and a verifier handed the grown registry by the issuer, with its disclosures, refuses with `e.state.conflict.acdc.revoked.f`. In each case the credential is refused. What differs is how much the verifier can say about why.

A verifier that wants to learn of revocations without waiting to be told can run an Observer: a small service, `python -m heti.observer`, that subscribes to a Registrar and keeps the latest verified registry histories it pushes. The verifier reads from it on its own machine with `Lockbox.verify_current_acdc(source=RegistrySource(...), freshness=..., recency=...)`, where `freshness` bounds how old the Observer's last update may be.

The Registrar is run on the issuer's behalf, and heti does not include one. The protocol between a Registrar and an Observer is heti's own, not yet written down as a specification, and no Registrar that speaks it is publicly available yet. So an Observer is useful only with an issuer that runs a compatible Registrar. Without one, a verifier learns of a revocation only when someone hands it the grown registry, as above.

## Other things a credential can do

- `churn(said=...)` appends an update that changes nothing. Blinded state hides when an issuer acts only if updates that change nothing happen too, so an issuer that cares about that schedules churn itself.
- `incept_registry()` makes an empty registry ahead of time, for when you need its identifier before the credential exists; `issue(registry=...)` then uses it. Each registry holds exactly one credential.
- `Lockbox.present(copies=..., schema=..., recipient=...)` presents a credential from a pool of copies held under different identifiers, so that two verifiers never see the same holder identifier and cannot link their records of Ada.
- `issue_signed` makes a credential that is signed but never anchored or stored, for one-off proofs; `verify_signed_acdc` checks it.

## Where to go next

- [Write a credential schema](schemas.md) explains the schema this guide uses and how to write your own.
- [Present a credential offline](offline-presentation.md) is for a verifier with no network.
- [Groups](multisig.md) covers credentials issued by several parties jointly.
