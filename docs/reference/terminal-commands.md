# Terminal commands

Every command the `heti` terminal accepts, as `help` lists them. [Use the terminal](../terminal.md) explains how to start it and what the names it shows mean. This page is generated from the code by `scripts/docs-reference`.

| Command | What it does |
|---|---|
| `help` | Show every command and what it does. |
| `open <path>` | Open the lockbox at <path>; I ask for its passcode. |
| `create <path>` | Create a new lockbox at <path>; I make its passcode and show it once. |
| `recovery` | Give an older lockbox a recovery code; I show it once. |
| `use <alias>` | Act as the identifier <alias> names from now on. |
| `identifiers` | List your own identifiers — the capacities you can act in. |
| `contacts` | List your contacts — every identifier an OOBI resolution has established. |
| `whois <alias-or-identifier-prefix>` | Show one entry whole: alias, kind, full identifier, OOBIs. |
| `find <text>` | Search your contacts and identifiers by alias or by prefix. |
| `status <alias>` | Summarize what an identifier's key state establishes. |
| `kel <alias> [--full]` | List an identifier's key events, one line each. |
| `rename <alias-or-identifier> <new-alias>` | Change your local alias; the identifier it names is untouched. |
| `resolve <url> [--alias <text>]` | Resolve somebody's OOBI into your contacts. |
| `remember <identifier> <alias>` | Write down an identifier that carries its own key, under a name you choose; nothing is fetched. |
| `confirm <alias>` | Record that you checked who is behind a contact, over a trusted channel. |
| `flags [<alias>] [--set <n>\|--clear <n>]` | Show what the digits on a name mean and what would clear them; bare, list everything flagged. |
| `refresh <alias>` | Fetch a contact's key history again and take up what it establishes. |
| `schemas [--known\|--pointed]` | List the schemas this lockbox holds, and the ones it has only been pointed at. |
| `schema <said-or-prefix>` | Show one schema whole: what it says it is, and what issuing under it would ask for. |
| `learn <file-or-url-or-said>` | Learn a schema — from a file, from an address, or from a pointer this lockbox already holds. |
| `registries` | List the registries of the credentials you issued, one apiece. |
| `issue <schema> [--to <alias>]` | Issue a credential under a schema this lockbox holds, in a registry of its own; I ask for each field it declares. |
| `grant <said> --to <alias> <file>` | Write a credential into a file for somebody to take up; --force writes over. |
| `admit <grant-file> [--receipt <f>]` | Take up a credential somebody granted you, and say what it establishes. |
| `spurn <grant-file> [--receipt <f>]` | Refuse a credential somebody granted you, without judging it. |
| `revoke <said>` | Revoke a credential you issued; the holder is not told. |
| `credentials [--held\|--issued]` | List the credentials the identifier you are acting as keeps. |
| `credential <said-or-prefix>` | Show one credential whole, and check where it stands right now. |
| `forget <said>` | Stop keeping a credential here; I ask you to type a word. Forgetting is not revoking. |
| `temp-witness` | Stand up a witness of your own that serves only until this session ends, so a first identifier has something to point at. |
| `witness <url>` | Learn where a witness lives, so you can designate it by name. |
| `mint [flags]` | Create an identifier of your own: --alias <text>, --witness <alias-or-identifier> (once per witness), --toad <n>, --no-witnesses to designate none on purpose, --delegator <alias-or-identifier>, --do-not-delegate. With none of the witness flags, this lockbox's own settings decide. |
| `publish <alias>` | Finish the witness receipts an identifier's latest key event is owed. |
| `rotate <alias> [flags]` | Rotate an identifier's keys: --cut <alias-or-identifier>, --add <alias-or-identifier>, --toad <n>. Saying nothing about witnesses keeps them as they were. |
| `abandon <alias>` | Give up an identifier's future for good; I ask you to type a word. |
| `delegation request <alias> <file>` | Write the request your delegator approves; --force writes over a file that is already there. |
| `delegation approve <in-file> <out-file>` | Approve somebody's request as the identifier you are acting as; --force writes over. |
| `delegation accept <alias> <file>` | Take up the approval your delegator handed back, so the identifier can act. |
| `multisig propose <alias> <file>` | Propose a multisig identifier: --member <alias-or-identifier> (once per member, you included), --threshold <n-or-weights>, --next-threshold <n-or-weights>, --witness <alias-or-identifier>, --toad <n>, --delegator <alias-or-identifier>, --force writes over. |
| `multisig review <file>` | Read a proposal whole before you sign it: its members, its thresholds, and whether anything has moved since. |
| `multisig join <in-file> <out-file>` | Sign a proposal as the identifier you are acting as; --force writes over. |
| `multisig assemble <alias> <in-file> <signature-file>...` | Fold the members' signatures in, and say what is still owed. Assembling again is how you resume; --out <file> for a grant, which is the one act whose result leaves here. |
| `multisig rotate <alias> <file>` | Propose changing who holds a multisig identifier: --member <alias-or-identifier> (once per remaining member), --departing <alias-or-identifier> for somebody leaving, --threshold, --next-threshold, --cut, --add, --toad, --force writes over. |
| `multisig issue <schema> <file>` | Propose issuing a credential jointly, in a registry of its own; --to <alias>, --force writes over. |
| `multisig revoke <said> <file>` | Propose taking back a credential the group issued; --force writes over. |
| `multisig grant <said> --to <alias> <file>` | Propose handing a credential the group issued to somebody outside it; --force writes over. Assembling one needs --out <file>, because a grant is the only act here whose result leaves this lockbox. |
| `pending` | List what is in flight here, and whether the next move is yours. |
| `backup <path>` | Write this lockbox to one encrypted file; --secret keys it with something other than your passcode, --force writes over. |
| `restore <archive> <path>` | Build a lockbox at <path> out of a backup, and say what it could not carry. |
| `quit \| exit` | Leave heti. |
