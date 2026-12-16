# Write a credential schema

[`membership.json`](../examples/schemas/membership.json) is the smallest realistic schema heti will issue a credential under: a club saying that one person is a member, and in what role. Copy it to start your own. This page explains what each part of it is for, then walks it from the file to a credential, one step per code block. The blocks are meant to be pasted in order into one Python session started at the root of a heti checkout, and the test suite runs exactly these blocks, so they work as written.

## The example schema

This is the whole file:

```json
{
  "$id": "",
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "Club Membership",
  "description": "A club's statement that one person is a member, and in what role.",
  "version": "1.0.0",
  "type": "object",
  "properties": {
    "v": {"description": "Version string", "type": "string"},
    "t": {"description": "Message type", "type": "string"},
    "d": {"description": "SAID of the credential", "type": "string"},
    "u": {"description": "A salty nonce", "type": "string"},
    "i": {"description": "AID of the issuer", "type": "string"},
    "rd": {"description": "SAID of the issuer's registry, when the credential is issued from one", "type": "string"},
    "s": {"description": "SAID of this schema", "type": "string"},
    "a": {
      "oneOf": [
        {"description": "SAID of the attribute block", "type": "string"},
        {
          "description": "Attribute block",
          "type": "object",
          "properties": {
            "d": {"description": "SAID of the attribute block", "type": "string"},
            "u": {"description": "A salty nonce", "type": "string"},
            "i": {"description": "AID of the member (the issuee)", "type": "string"},
            "dt": {"description": "When the credential was issued", "type": "string", "format": "date-time"},
            "memberName": {"description": "The member's name as the club records it", "type": "string"},
            "role": {"description": "What the member does in the club", "type": "string", "enum": ["member", "secretary", "treasurer"]}
          },
          "required": ["d", "i", "dt", "memberName", "role"],
          "additionalProperties": false
        }
      ]
    }
  },
  "required": ["v", "d", "i", "s", "a"],
  "additionalProperties": false
}
```

## What each part of the schema is for

`$id` is the schema's name, and it is empty in the file on purpose. A schema is named by its SAID, a digest computed over the schema with `$id` empty and then written into `$id`. Anyone holding the bytes can recompute it, so the name proves the content.

`$schema`, `title`, `description` and `type` are ordinary JSON Schema. The title and description are for people; nothing checks them, but they are part of the bytes, so they are part of the SAID.

`version` is the schema's own version, three numbers such as `1.0.0` with nothing after them. keripy's registry and its IPEX handler refuse a schema that has none, so leave it in, and give a changed schema a new version as well as the new SAID it gets anyway.

The top-level `properties` describe the credential envelope, and heti writes every one of them for you. `v` is the version string, `t` the message type, `d` the credential's own SAID, `i` the issuer, and `s` the schema's SAID. `rd` names the registry heti records the credential's standing in, which is where a revocation goes. heti issues every credential from a registry of its own and fills `rd` for you. A credential issued straight from an identifier, with no registry and so no way to revoke it, needs a schema that forbids `rd` altogether, so that nobody can put a revocable credential beyond revocation by leaving its registry out; this schema is for revocable credentials. `u` is a salty nonce. When a schema declares a `u`, heti fills it with a fresh random value, and that stops anybody who can guess what a credential says from confirming the guess against its published SAID. Leave it declared.

`a` is the attribute block, which holds what the credential says. It is a `oneOf` with two arms because a holder may present the block either in full, as an object, or compacted to its SAID, a string, and the schema has to accept both. Inside the object arm, `d` is the block's own SAID and `u` is another nonce, and heti fills both. `i` is the member, the issuee, and heti fills it from the `issuee=` you pass when you issue. `dt` is when the credential was issued, and you supply it. `memberName` and `role` are the club's own fields, and this is where your fields go.

`required` and `"additionalProperties": false` make the schema refuse anything it does not name, at both levels. A credential carrying a field nobody declared is refused when it is issued, not discovered later by whoever verifies it.

## Step 1: compute the schema's SAID

Read the file and SAIDify it with heti's own `saidify`, naming `$id` as the field that holds the SAID. The result is a copy of the schema with `$id` filled in; the file itself is not changed.

```python
import json

from heti.anchored.consume import saidify

with open("docs/examples/schemas/membership.json", encoding="utf-8") as file:
    draft = json.load(file)

schema = saidify(draft, label="$id")
said = schema["$id"]
print(said)
```

For this file, `said` is `EAzbJ_1APw_n2nik-WN65xNR389zWF6L7lEX6w1vNusf`. Change one character anywhere in the file and it becomes a different SAID.

## Step 2: check that the SAID reproduces

This is the check anybody receiving the schema makes. SAIDifying a schema whose `$id` is already filled recomputes the digest over the same bytes, so it must land on the same value.

```python
assert saidify(schema, label="$id")["$id"] == said
```

## Step 3: hand it to a lockbox

A lockbox only issues and verifies under schemas it has learned. `learn_schema` takes the SAIDified schema as bytes, checks that its `$id` reproduces, stores it, and returns the SAID. The lockbox here lives in a throwaway directory, with a passcode and recovery code heti generates; a real one keeps both.

```python
import tempfile

from heti.anchored.produce import Lockbox, new_passcode, new_recovery_code

box = Lockbox.create(path=tempfile.mkdtemp() + "/club", passcode=new_passcode(),
                     recovery=new_recovery_code())
learned = box.learn_schema(raw=json.dumps(schema).encode())
assert learned == said
```

A lockbox can also fetch a schema rather than be handed it. `await box.resolve_schema(oobi=url)` fetches the schema from an address someone gave you and learns it if its `$id` matches its content, and `await box.resolve_schema(said=...)` fetches one that a credential or another schema names, and refuses an answer whose SAID is not the one asked for. Either way the schema is learned once and never updated.

## Step 4: issue a credential under it

Mint an identifier for the club and one for the member, then issue. Minting and issuing are `async`, so a plain script runs each through `asyncio.run`. These identifiers have no witnesses, which is fine for trying things out and wrong for anything real, because nobody else could confirm their key history.

```python
import asyncio

issuer = asyncio.run(box.mint(witnesses=(), toad=0))
member = asyncio.run(box.mint(witnesses=(), toad=0))

issued = asyncio.run(issuer.issue(
    schema=said,
    issuee=member.aid,
    attributes={"dt": "2026-10-09T12:00:00+00:00", "memberName": "Ada Lovelace",
                "role": "secretary"},
))
print(issued.said)
```

You supplied only `dt`, `memberName` and `role`. heti filled the rest of the attribute block and the envelope, gave the credential a registry of its own, checked the credential against the schema before anchoring anything, and wrote the schema's SAID into the credential's `s` field. `issued.acdc` holds the credential's bytes, ready to convey to the member.

## Step 5: close the lockbox

```python
box.close()
```

## The rule that makes a mistake permanent

A schema's SAID becomes part of every credential issued under it, in that credential's `s` field, and the credential's own SAID is computed over that. So a schema can never be edited. Change anything in it, even a description or the spelling of a title, and it is a different schema with a different SAID, which credentials already issued do not name. If you edit a SAIDified schema and forget to SAIDify it again, `learn_schema` refuses it with `e.input.format.schema.f`, because its `$id` no longer matches its content. If you SAIDify it again, you have made a new schema, and everyone who verifies your credentials needs to learn that one too. Get the fields right before you issue the first credential, and when they must change, publish the new schema alongside the old one rather than in place of it.

## Where to go next

- [Issue, present and revoke credentials](credentials.md) uses this schema throughout.
- The [JSON Schema](https://json-schema.org/) documentation covers the parts of a schema that are not specific to credentials.
