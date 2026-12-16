# The terminal's design

[Use the terminal](../terminal.md) says how to use `heti`, the terminal program. This page says why it works the way it does, for anyone changing it or building a similar interface over heti.

## A thin layer over the library

Every command is a call into the library, and the terminal has no capability of its own. When the terminal needed something the library could not do, such as listing an identifier's key events one by one, the library gained it first and the terminal called it. So a program that never opens the terminal can do everything a person at the terminal can.

It lives in `heti.tui`, behind the `tui` extra, so that applications using the library carry no interface dependencies. The `heti` command is always installed; if the extra is missing, it says so in one sentence and names the install command. Nothing under `heti.anchored` or `heti.ephemeral` may import the terminal or its alias code, and a test inspects the source to make sure. What a screen shows is downstream of what was verified, never an input to it.

It is a prompt with a scrollback, not a full-screen application. Selecting and copying text has to work the way the terminal's own selection works, and the scrollback is a record of what was done.

## One lockbox, one identifier at a time

A session has one open lockbox and one active identifier, the capacity in which acts are performed, set with `use <alias>`. Every command that acts says which identifier it acted as. A command that acts with no active identifier refuses rather than guessing or prompting, because a prompt at that moment would ask a person to choose a capacity while they are thinking about something else. The library never picks an identifier for you; the terminal may, only because you told it to.

The recovery code is asked for once per sitting, at the first act that needs it, and forgotten when the lockbox closes.

## Two vocabularies

The library's documentation says AID and facet. The terminal says identifier, contact and alias, and never the first two. An identifier is one of yours; a contact is anyone's identifier the lockbox has learned from an OOBI. Mixing the registers would ask a person to learn the architecture in order to use the tool.

The terminal says multisig, though, rather than a plainer phrase such as "shared". A euphemism would describe the general idea of acting jointly, and multisig is one specific way of doing it.

## Errors in a person's words

Library errors are written for developers. The terminal keeps every error's code and rewords the message for the person at the keyboard, from a table keyed by code. A code with no entry in the table shows the library's own message, which is always a complete and correct sentence even when it is not phrased for a person. A test lists every code a person can reach and fails when one has no entry. The code is what makes the rewording possible, and the table is shaped so that it could be translated.

## Names before identifiers

Every party is shown by its alias, and an identifier is shown whole or not at all. A shortened identifier invites a person to compare the first few characters of two values and conclude they are the same, which is exactly the mistake an attacker who has generated a lookalike identifier wants them to make. An identifier with no alias is shown in full, because inventing a name for it would be worse than showing the bytes.

heti composes aliases from who, role and scope, following the [Conventions for Opaque Identifier Aliases](https://github.com/dhh1128/coia), rather than storing whatever a person types, because only a composed alias can be maintained. heti can tell from the parts whether an identifier is the person's own, and can decide honestly when a renamed contact should be marked unverified again. An alias a person typed as a single label is still accepted and kept as written.

The flags after an alias are maintained by heti where it can observe the grounds: an identifier abandoned, a duplicity found, a witness that declares itself test infrastructure. Once set, those are never cleared, so a test witness cannot later declare itself something else and launder the identifiers minted against it. A flag may change what a screen says, and never what heti does. The day a digit decided an outcome, a nickname would have become evidence.

Beside each alias, a short colored rendering of the identifier, drawn by the [entviz](https://pypi.org/project/entviz/) library, helps a person recognize an identifier they have seen before. It is a recognition aid and never a verification one: no screen invites a comparison of two renderings, and the only way to clear the unverified flag is `confirm`, which compares the whole value over a channel the person trusts. `whois` prints the whole identifier once, on its own line, so that double-clicking it selects exactly the value.

Color never carries meaning on its own; every meaning is also a word. The colored and uncolored forms of every screen are tested to be the same width and to agree everywhere outside a rendering.

## Files, not transport

The terminal moves nothing between people. A command whose result is for someone else writes a file, and the command that takes it in reads one. This keeps the terminal honest about what it knows: it can say that a group member has not signed the copy you hold, never that they refused, because nothing tells it about refusals. The rotation screen of a group, where control changes hands, is held to that strictly, and a test sweeps every screen for words such as "agreed" or "departed" that would claim more than the bytes show.

`pending` lists what is waiting and whose move it is, and the terminal says how many items are waiting when a lockbox opens, because a queue nobody looks at is no better than none.

## A temporary witness that really is temporary

`temp-witness` runs a real keripy witness for the length of the sitting, so that a first identifier has something to point at. It promises to stop when the session does, and keeps that promise by stopping when the process exits, which covers every way a session can end: typed `quit`, a piped script finishing, or a program driving the terminal in-process. The witness runs on a thread of its own because each typed line runs its own short event loop, and a witness started on one would die with it.

## Tested end to end

`heti demo` is a story told only in typed commands, and its output is compared against a stored transcript on every build. If a screen changes, the transcript has to be regenerated and the difference reviewed. Every screen is produced through an injected console, so a test can feed it input and read its output without a terminal.
