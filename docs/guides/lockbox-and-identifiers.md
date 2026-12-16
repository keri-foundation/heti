# Keep identifiers in a lockbox

<!-- runs: tests/docs/test_runnable_pages.py -->

This guide covers the life of the identifiers your application controls: creating the [lockbox](../concepts.md#lockbox) that holds them, making one, finding it again after a restart, rotating its keys, finishing the job when a witness was down, retiring it, and backing the whole lockbox up. It also says which secrets your application has to keep, and where.

The code blocks are one script, in order, and the test suite runs it. Like the [tutorial](../tutorial.md), it uses `TemporaryWitnesses`, which run inside the script and stop with it. An identifier made against them is useless afterwards, because its witnesses are written into its history for good; [Choose witnesses](witnesses.md) covers witnesses that last.

## Create a lockbox

A lockbox is a directory on disk that holds one party's private keys, the key histories of its identifiers, its contacts, its schemas and its credentials. It is opened with a passcode, and it needs a recovery code before it can create or rotate an identifier.

```python
import asyncio
import tempfile

from heti.anchored.produce import Lockbox, new_passcode, new_recovery_code
from heti.errors import BakoboError
from heti.testing import TemporaryWitnesses

home = tempfile.mkdtemp()
passcode = new_passcode()
recovery = new_recovery_code()


async def main():
    witnesses = await TemporaryWitnesses(count=3).start()
    box = Lockbox.create(path=f"{home}/ours", passcode=passcode, recovery=recovery)
```

The two secrets do different jobs, and they belong in different places.

The passcode opens the lockbox and encrypts the secret values in it, including private keys. heti generates it, because a passcode should be a secret nobody chose: `new_passcode()` returns 21 random characters in the format keripy, the KERI library heti is built on, reads. Your application needs it every time it opens the lockbox, so it belongs in your application's secret store, beside its other credentials.

The recovery code protects the keys your identifiers will rotate to. Every identifier commits in advance to its next key, so that a thief who steals the current one still cannot rotate ([How heti works](../how-heti-works.md#a-history-that-lets-keys-change) explains why). heti keeps those next keys sealed under the recovery code, so that a thief with the lockbox and the passcode cannot rotate first. heti never stores the recovery code. You need it to create, rotate or retire an identifier, and not to sign or issue. So it does not belong beside the passcode: a person should write it down and keep it apart from the lockbox and from every backup. If it is lost, none of the lockbox's identifiers can ever rotate again, although their current keys can still sign.

`Lockbox.create` holds the recovery code in memory until the lockbox closes, which is why this script can make and rotate an identifier without passing it again. A lockbox opened later holds it only if you pass it to `Lockbox.open(recovery=...)`; otherwise `mint`, `rotate` and `abandon` each take `recovery=` for that one act.

The passcode does not hide everything. The lockbox's directory still shows which identifiers and contacts it holds and what you called them, to anyone who can read it, so treat the directory itself as sensitive.

## Make an identifier

An identifier needs witnesses, and heti will designate only a witness whose address the lockbox already knows. `learn_witness` resolves a witness's [OOBI](../concepts.md#oobi), a URL its operator gives you, and returns the witness's identifier:

```python
    known = [await box.learn_witness(oobi=oobi) for oobi in witnesses.oobis]
    ours = await box.mint(witnesses=known, toad=2, alias="ours")
    print("minted at sequence number", ours.key_state.sn,
          "with", len(ours.key_state.witnesses), "witnesses")
```

```text
minted at sequence number 0 with 3 witnesses
```

`mint` creates a [transferable identifier](../concepts.md#transferable-and-non-transferable), which heti calls a [facet](../concepts.md#facet), and returns once enough witnesses have receipted its first event. `toad=2` is that threshold: two of the three witnesses must sign a receipt for every event. `witnesses` has no default, and neither does `toad` once you name witnesses. An identifier without witnesses is possible and is a weak one, so heti makes you ask for it with `witnesses=[]`, rather than letting you get it by leaving an argument out.

`ours.aid` is the identifier itself, the string other parties will know you by. `alias` is a nickname for your own use. Only this lockbox ever sees it, and two facets may share one.

## Find it again

A real application closes its lockbox and opens it again later, in another process. Facets are found again by identifier or by alias:

```python
    aid = ours.aid
    box.close()

    box = Lockbox.open(path=f"{home}/ours", passcode=passcode)
    ours = box.facet(aid=aid)
    print("found by its identifier:", ours.aid == aid)
    print("found by its alias:", box.facet(alias="ours").aid == aid)
    print("facets in this lockbox:", len(box.facets()))
```

```text
found by its identifier: True
found by its alias: True
facets in this lockbox: 1
```

Store the identifier, not the alias, if your application needs a stable handle. An alias lookup that matches more than one facet raises rather than guessing which one you meant.

`facets()` lists both your own facets and the contacts you have resolved. Your own are `OwnFacet` instances, which can sign, rotate and issue; contacts are `OtherFacet` instances, which can do none of those things.

A lockbox can be open in only one place at a time. A second `Lockbox.open` of the same directory in the same process raises `e.state.conflict.lockbox.open.f`, and another program trying to open it raises `e.state.conflict.lockbox.held.f`. Within a process, share the one `Lockbox` object between threads; it is safe to do so. Lockboxes also work as context managers, `with Lockbox.open(...) as box:`, which closes them even when something raises.

## Rotate its keys

Rotating replaces the facet's current keys with the ones it committed to, and commits to a new next set. Because this lockbox was opened without the recovery code, the rotation has to be given it:

```python
    try:
        await ours.rotate()
    except BakoboError as refusal:
        print("without the recovery code:", refusal.code)
    state = await ours.rotate(recovery=recovery)
    print("rotated to sequence number", state.sn)
```

```text
without the recovery code: e.state.missing.recovery-code.f
rotated to sequence number 1
```

`rotate` can also change the witness set: `cuts=` names witnesses to drop and `adds=` names witnesses to add, with a new `toad=` if the threshold should change.

## When a witness is down

Witnesses go down. When an event gathers fewer receipts than its `toad` within the time allowed, `mint`, `rotate`, `anchor` and `issue` raise `e.state.pending.witness.r`. The event still exists in your lockbox; it just has not been published yet. The code ends in `r`, which means it can clear with time, and nothing needs to be redone.

`pending()` lists what is waiting, and `publish()` finishes collecting receipts once the witnesses are back. This snippet is not part of the script, because the script's witnesses never go down:

```py
try:
    facet = await box.mint(witnesses=known, toad=2, alias="ours")
except BakoboError as refusal:
    if refusal.code != "e.state.pending.witness.r":
        raise
    (row,) = [row for row in box.pending() if row.act == "witness-receipts"]
    print(row.aid, "has", row.held, "of", row.needed, "receipts; missing", row.missing)
    facet = box.facet(aid=row.aid)

# later, once the witnesses answer again
await facet.publish()
```

If a facet's latest event is still short of receipts, the next call that would add an event to that facet finishes the pending one instead and adds nothing new: it returns once the witnesses answer, and raises the same code if they still do not. So calling `rotate` again after a pending rotation finishes that rotation rather than rotating twice. If the next call was a different act, such as an `anchor` after a pending `rotate`, call it once more after it returns. You do not have to do any of this by hand: heti also collects owed receipts on its own whenever the lockbox is open with an event loop running, and `publish()` is how you wait for that to finish.

When everything has been published, there is nothing pending:

```python
    print("waiting on anything:", box.pending())
```

```text
waiting on anything: ()
```

`pending()` reads what keripy already keeps on disk, needs no network and runs no background loop, so an application can show it as a queue at any time. Besides witness receipts, it lists [delegation](delegation.md) approvals and [group](multisig.md) signatures that are still outstanding, and each row says whether the next move is yours.

## Retire an identifier

`abandon` rotates to an empty set of next keys. After that the identifier can never rotate or sign another key event, and every verifier that fetches its history can see so. There is no way back, which is why it is a separate verb rather than an option of `rotate`:

```python
    spare = await box.mint(witnesses=known, toad=2, alias="spare", recovery=recovery)
    state = await spare.abandon(recovery=recovery)
    print("the spare is abandoned:", state.abandoned)
```

```text
the spare is abandoned: True
```

## Back up and restore

A backup is an encrypted archive of the whole lockbox: keys, key histories, contacts, schemas, credentials, configuration and the sealed next keys. It does not contain the recovery code. The lockbox must be closed while it is backed up:

```python
    box.close()
    backup = Lockbox.back_up(path=f"{home}/ours", passcode=passcode,
                             archive=f"{home}/ours.backup")
    restored = Lockbox.restore(archive=backup.archive, path=f"{home}/restored", secret=passcode)
    with Lockbox.open(path=restored.path, passcode=passcode) as again:
        print("the restored lockbox holds", len(again.facets()), "facets")
    print("identifiers to look up again:", len(restored.reresolutions))

    await witnesses.stop()


asyncio.run(main())
```

```text
the restored lockbox holds 2 facets
identifiers to look up again: 3
```

The archive is encrypted with the lockbox's passcode unless you pass `secret=` to `back_up`, which must be a value in the same format, made with `new_passcode()`. Restore takes the archive's secret; the restored lockbox opens with the original passcode, and still needs the recovery code to create or rotate.

A backup is a snapshot, and two things about it go stale. A backup made before a rotation cannot sign after that rotation, because it does not have the key that became current, and heti has no way to recover signing from such an archive. And the addresses of your contacts and witnesses may have changed since the backup was made, so `restore` returns `reresolutions`, a list of the identifiers whose whereabouts you should look up again before relying on them. Here they are the three witnesses.

Keep the archive and the recovery code apart. Anyone holding both, plus the secret, holds the identifiers.

## Lockboxes made before recovery codes

A lockbox created by an older heti, before recovery codes existed, has none. Give it one with `Lockbox.set_recovery(recovery=...)`, or the terminal's `recovery` command, and then rotate each existing identifier once, which replaces a next key that could be derived from the passcode with a sealed random one. Until that rotation, the facet's `split` property is `False`.

## How large a lockbox may grow

A lockbox's stores are LMDB databases, and LMDB fixes each store's largest size when the store opens. heti sets it at 16 GiB, enough for about a million credentials from one issuer. On Linux and macOS that is reserved address space rather than disk, so the files grow only as they are used; Windows creates the files at full size. Set the environment variable `HETI_LMDB_MAP_SIZE` to a number of bytes to choose another size for every store the process opens.

A full store refuses every write with `e.self.resource.store.full.f`, and retrying will not help. Set `HETI_LMDB_MAP_SIZE` higher and restart; LMDB keeps the larger size when the store reopens, so nothing needs copying.

## Where to go next

- [Issue, present and revoke credentials](credentials.md) puts an identifier to work.
- [Choose witnesses](witnesses.md) is about the decision this script made with throwaway ones.
- [Keep keys outside the lockbox](external-signers.md) is for keys held in hardware.
- The [API reference](../reference/api.md#lockbox) lists every argument of `Lockbox` and `OwnFacet`.
