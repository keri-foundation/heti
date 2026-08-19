"""Making a transcript comparable, without pretending it is deterministic.

Nothing about a real run repeats: identifiers and SAIDs are fresh key material, event SAIDs
cover their own timestamps, witnesses bind whatever ports are free, and lockboxes live in a
temporary directory. A golden file over raw output could never match, so comparison runs over a
*scrub* that puts a stable placeholder where each of those was.

Substitution is by **exact value**, not by pattern, wherever the value is known. That is the
house rule already used by the screen-parity tests for the few screens that cannot render twice
identically, and it is the safer half of this module: a pattern broad enough to catch every SAID
is broad enough to catch things that are not SAIDs, and a transcript quietly over-scrubbed is a
transcript that stops being able to fail. Patterns are used only for what cannot be enumerated —
timestamps and ports — and each is written to match one shape rather than anything that looks
like it.

A value's **pill** is scrubbed with it. The pill is a rendering *derived* from the value, so
replacing the value alone would leave four glyphs behind that differ every run; and it has to be
replaced first, because the pill's own cells contain characters of the value.
"""

from __future__ import annotations

import re

__all__ = ["Scrub", "scrub"]

_WHEN = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}\+\d{2}:\d{2}")
"""An ISO-8601 stamp in the form keripy writes: `nowIso8601` always emits microseconds and a
numeric offset, so this matches what heti produces rather than ISO-8601 in general."""

_PORT = re.compile(r"(?<=127\.0\.0\.1:)\d{2,5}")
"""A port, and only ever one that follows the loopback address — which is the only place the
demo's own ports appear. Written as a lookbehind so the address stays in the transcript, since
`http://«host»:«port»/` would hide that these witnesses are local."""


class Scrub:
    """The values one run produced, and what to call each of them in the transcript."""

    def __init__(self) -> None:
        self._named: dict[str, tuple[str, bool]] = {}

    def name(self, value: str, placeholder: str, *, drawn: bool = False) -> str:
        """Record that `value` should read as `placeholder`, and hand the value back.

        Returning the value makes this usable inline at the point one is learned, which is the
        only place it is reliably known.

        ``drawn`` says whether this value is one the screens render as a pill — an identifier or
        a SAID. It is stated by the caller rather than guessed at, because entviz fails closed on
        anything that is not an entropy value and a file path is not one. Asking for the pill of
        a path is a mistake in this module, not a condition to swallow.
        """
        if value and value not in self._named:
            # FIRST name wins. A value is named where it is learned, which is where the demo
            # knows what it is; a later sweep over some collection is a safety net and must not
            # talk over that. The case that forced this: a group identifier IS the SAID of its
            # inception event (@7eqlgph8), so naming a group's whole key history re-offers the
            # identifier under a duller name and renamed it everywhere it appeared.
            self._named[value] = (placeholder, drawn)
        return value

    def __call__(self, text: str) -> str:
        """The transcript, with everything this run happened to produce taken out of it."""
        from heti.tui.pill import render_pill, render_whois

        # Longest first, so a value that contains another — a SAID inside an OOBI URL — is
        # replaced as itself rather than being broken in half by the shorter one.
        for value in sorted(self._named, key=len, reverse=True):
            placeholder, drawn = self._named[value]
            if drawn:
                # Before the value itself: a pill's cells are drawn FROM the value, so
                # replacing the value first would leave the pill unmatchable.
                text = text.replace(render_whois(value).plain, f"«whois {placeholder}»")
                text = text.replace(render_pill(value).plain, f"«pill {placeholder}»")
            text = text.replace(value, f"«{placeholder}»")
        text = _WHEN.sub("«when»", text)
        return _PORT.sub("«port»", text)


_SURVIVOR = re.compile(r"[A-Za-z0-9_-]{44}")
"""A CESR qb64 primitive that got through — 44 characters is the length of every identifier and
SAID heti prints in full. Used to *detect* an unscrubbed value, never to replace one: this is
exactly the over-broad pattern the module refuses to substitute with, and the difference is that
a false positive here fails a test rather than silently editing a transcript."""

_GLYPHS = frozenset("▁▂▃▄▅▆▇█")
"""The block characters entviz draws a pill with. A pill whose value was never named leaves
these behind, and they differ every run — so their presence after a scrub is the same defect as
a surviving value, in the one form the length rule above cannot see."""


def residue(text: str) -> tuple[str, ...]:
    """What a scrub failed to take out, if anything — the check that keeps a golden honest.

    Naming values one at a time is fine until somebody adds an act, and then the transcript
    quietly stops being comparable: two runs differ, and the only symptom is a golden test that
    fails for a reason nobody can read. This turns that into a sentence naming what escaped.

    It exists because the failure actually happened: adding a second registry and a second
    credential to the story left both unnamed, and the diff between two runs was the first
    anyone knew of it.
    """
    found = list(dict.fromkeys(_SURVIVOR.findall(text)))
    if any(character in _GLYPHS for character in text):
        found.append("an unnamed value's pill (block glyphs survived the scrub)")
    return tuple(found)


def scrub(text: str, *, named: dict[str, str]) -> str:
    """One-shot form, for a caller holding all the values already."""
    scrubbing = Scrub()
    for value, placeholder in named.items():
        scrubbing.name(value, placeholder)
    return scrubbing(text)
