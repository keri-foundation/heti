# Configuration

The heti library takes its settings as arguments, in code. It reads one environment variable of its own, and a configuration file only when your application asks it to. The terminal and the Observer read a little more. This page lists all of it.

## Environment variables

| Variable | Read by | Meaning |
|---|---|---|
| `HETI_LMDB_MAP_SIZE` | the library, whenever it opens a lockbox's stores | The largest size, in bytes, of each store. A positive integer; the default is 17179869184 (16 GiB). On Linux and macOS it reserves address space, not disk. An invalid value raises `e.self.config.store.map-size.f` before anything is opened. |
| `XDG_CONFIG_HOME` | `heti.config` | The directory that holds `heti/config.toml`. The default is `~/.config`. |
| `HETI_OBSERVER_PASSCODE` | `python -m heti.observer` | The passcode of the Observer's lockbox. Required. |
| `NO_COLOR` | the terminal | Any value turns color off. Takes precedence over `FORCE_COLOR`. |
| `FORCE_COLOR` | the terminal | Any value turns color on even when output is not a terminal. |

## The configuration file

`~/.config/heti/config.toml`, or `$XDG_CONFIG_HOME/heti/config.toml`. heti only ever reads it.

```toml
[witnesses]
oobis = [
  "http://witness.example:5642/oobi/BGKVzj4ve0VSd8z_AmvhLg4lqcC_9WYX90k03q-R_Ydo/controller",
  "http://witness.example:5643/oobi/BBilc4-L3tFUnfM_wJr4S4OJanAv_VmF_dJNN6vkf2Ha/controller",
]
toad = 2

[alias]
language = "en"

[fitness]
min_witnesses = 2
```

| Key | Meaning |
|---|---|
| `witnesses.oobis` | The OOBIs of the witnesses new identifiers should name by default. A list of non-empty strings. |
| `witnesses.toad` | The witness threshold to use with them: an integer from 0 to the number of OOBIs. Required when `oobis` is given. |
| `alias.language` | The language the terminal writes aliases in. It changes only the word for yourself in the aliases of your own identifiers. The default is `en`. |
| `fitness.min_witnesses` | The fewest witnesses you want an identifier to have. The terminal flags one with fewer as unfit (flag `4`). With no value, it has no opinion. |

Any other key is refused, so that a typo such as `oobi` for `oobis` cannot quietly mean "no witnesses". A file that is not valid TOML raises `e.input.format.config.f`, and one with the wrong shape or an unknown key raises `e.input.format.config.witnesses.f`.

### Who reads it

The terminal reads it when it creates a lockbox, and copies the file into the lockbox's directory. From then on that lockbox uses its own copy, which also travels with its backups. Editing the file in `~/.config` affects only lockboxes created afterwards.

The library never reads it on its own: `Lockbox.create` and `mint` do not consult it. An application that wants the same defaults calls `heti.config.load()`, which returns a `Settings` value, or `None` when there is no file, and passes `settings.oobis` and `settings.toad` on itself.

## Lockbox arguments

Some settings that might be expected in a configuration file are arguments to `Lockbox.create` and `Lockbox.open` instead, and must be passed every time the lockbox is opened, because heti does not store them:

| Argument | Default | Meaning |
|---|---|---|
| `timeout` | 30 | Seconds to wait for witness receipts, for verbs that take no `timeout=` of their own. |
| `retention` | 7200 | Seconds to hold a group grant that arrived with too few signatures. |
| `egress` | `None` | Which addresses heti may connect to. See [Deploy heti](../guides/deploying.md#limit-where-heti-connects). |
| `key_state` | ask the witnesses, then use the copy held | Where verification looks for an issuer's key history. See [Deploy heti](../guides/deploying.md#where-verification-looks-for-key-histories). |
| `recovery` | none | The recovery code, held in memory until the lockbox closes. Required by `create`. |
