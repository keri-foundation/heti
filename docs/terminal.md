# Use the terminal

heti includes a terminal program, `heti`, for the times a person rather than a program needs to do this work: making an identifier of your own, keeping contacts, issuing a credential by hand, or looking inside a lockbox an application created. Every command is a call into the library, and nothing it does is out of reach of a program that never opens it.

## Start it

The terminal needs the `tui` extra ([Install heti](installing.md#optional-parts)). Then:

```sh
heti
```

`help` lists every command, and the [command reference](reference/terminal-commands.md) has the same list. `quit` leaves.

## Watch it work first

```sh
heti demo
```

The demo runs a short story in about five seconds. Three people, alice, bob and carol, each get a lockbox, with two real witnesses running in the same process. They introduce themselves, and then a credential is issued, granted, admitted, presented to a third party and checked. Every line it prints is a command you could type yourself.

`heti demo --watch` shows it as it happens, in color if your terminal supports it, pausing between acts; type `q` at a pause to stop. `--home <directory>` keeps the three lockboxes afterwards so that you can open one, and `--keep-witnesses` keeps the witnesses running after a watched demo so that those lockboxes still have somewhere to publish. The [transcript of a demo run](https://github.com/keri-foundation/heti/blob/main/docs/demo-transcript.txt) is checked against a live run on every build.

## A first identifier

An identifier needs a witness, and `mint` refuses to name one whose address the lockbox does not know. If you are not running a witness yet, `temp-witness` starts one inside the session:

```text
heti> temp-witness
heti> witness <the address it printed>
heti> create ./my-lockbox
Your recovery code is <eight groups of four characters, printed once>.
Type the recovery code back: <the code just printed>
heti> mint --alias mine --witness <the identifier that printed> --toad 1
```

`create` makes a lockbox, shows its passcode once, and shows a recovery code, which you need to create, rotate or retire identifiers. Write the recovery code down and keep it apart from the lockbox and its backups. [Keep identifiers in a lockbox](guides/lockbox-and-identifiers.md#create-a-lockbox) explains both secrets.

A temporary witness stops when the session ends, and an identifier names its witnesses for good, so an identifier minted against one is useless tomorrow. Use it to see how the pieces fit. For an identifier you mean to keep, run a witness that lasts ([Choose witnesses](guides/witnesses.md)) and learn it with `witness <url>`.

## Name your witnesses once

Once you have witnesses you mean to keep, write them into `~/.config/heti/config.toml` (or `$XDG_CONFIG_HOME/heti/config.toml`) instead of typing them on every `mint`:

```toml
[witnesses]
oobis = [
  "http://witness.example:5642/oobi/BGKVzj4ve0VSd8z_AmvhLg4lqcC_9WYX90k03q-R_Ydo/controller",
  "http://witness.example:5643/oobi/BBilc4-L3tFUnfM_wJr4S4OJanAv_VmF_dJNN6vkf2Ha/controller",
]
toad = 2
```

`create` copies that file into the new lockbox and says so. From then on the lockbox uses its own copy: `mint` with no witness options names those witnesses with that threshold, and editing the file in `~/.config` changes what your next lockbox starts with, not what an existing one does. `--witness` and `--toad` override it for one command, and `--no-witnesses` mints with none on purpose. heti never writes this file. The [configuration reference](reference/configuration.md) lists every key.

## What the names mean

The terminal names every party by an alias, never by a shortened identifier, because two identifiers that share their first few characters are easy to confuse and impossible to tell apart at a glance. heti builds each alias from three answers, following the [Conventions for Opaque Identifier Aliases](https://github.com/dhh1128/coia) (COIA): who the identifier belongs to, in what role, and in what context, as in `marta-founder-acme`. An alias is your own label and means nothing to anyone else.

A comma and digits after an alias are flags that warn about the identifier, as in `marta-founder-acme,0`:

| Flag | Meaning |
|---|---|
| `0` | Unverified: nobody has checked, by some trusted channel, that this identifier belongs to the party named. |
| `1` | Pairwise: meant for one relationship only. |
| `4` | Unfit: built more weakly than your policy asks for. |
| `5` | Second-hand: came from an import or a restore, so earlier checking does not carry over. |
| `6` | Test: belongs to a test or demo setting. heti adds it when any of an identifier's witnesses declares itself a test witness, as `temp-witness` does. |
| `7` | Do not use: you decided not to deal with this party. |
| `8` | Retired: the identifier has been abandoned. |
| `9` | Compromised: there is evidence someone else controls it. |

heti sets `0`, `4`, `6`, `8` and `9` itself from what it observes. It cannot observe the other three, so you set those with `flags <alias> --set <n>`. `confirm <alias>` clears `0` after you have compared the full identifier with its owner over a channel you trust, such as in person or on a call. `flags` with no alias lists every flagged entry.

Flags change what the screen says, and never what heti does. A credential from an identifier flagged `0` is checked exactly as strictly as any other.

`whois <alias>` prints the whole identifier on one line, for copying. Beside each name in a listing, a short colored rendering of the identifier helps you recognize one you have seen before. It is for recognizing, not for checking: compare whole identifiers when it matters.

Colors follow the usual conventions: `NO_COLOR` turns them off, and `FORCE_COLOR` turns them on when output is not a terminal.

## Exchanging files

The terminal moves no messages between people. A command that produces something for someone else, such as `grant`, `delegation request` or `multisig join`, writes it to a file, and you send the file however you like. The command that receives it, such as `admit`, `delegation accept` or `multisig assemble`, reads it. `pending` lists what is waiting on you, or on others.

[The design of the terminal](design/terminal.md) explains these choices at more length.
