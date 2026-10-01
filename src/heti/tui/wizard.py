"""Asking a person for a credential's attributes, however deeply the schema nests them.

The screen `issue` puts in front of somebody. It walks `SchemaEntry.shape` — the whole
declaration, not just its top layer — and asks once per field, in the order the schema declares
them (`this.i` @29fgxphv).

**A dotted path carries where you are; the indentation only helps.** `constraints.acts[0]` says
it in words, and words survive what indentation does not: prompts scroll, long ones wrap and
destroy the alignment, and somebody answering the seventh question cannot see the first. That is
the display doctrine's own rule that colour never carries a meaning alone (@79hc8zgy), applied to
a second visual cue.

**A count is a plain prompt, not a macro.** Recursion finishes an object by itself, because its
shape is fixed; a list has an unknown length, so the wizard asks how many and then asks that many
times. The answer to "how many?" is a number a person types bare — giving it macro syntax would
teach that the syntax means "answering normally", which is the one thing it must not mean.

**The judgment here may only ever re-ask.** Everything this module checks is a second, weaker
copy of what the schema enforces, and that is safe in exactly one direction. More permissive than
the schema costs nothing: the issuance fails at validation, where it failed before any of this
existed. More restrictive makes a valid credential unissuable, and heti offers no file door round
it. So a failed check warns, re-asks once, and accepts the same answer given twice — advisory by
construction rather than by getting every case right.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone

from heti.tui import errors
from heti.tui.safe import safe

__all__ = ["asked"]

SKIP = object()
"""What an unanswered optional field yields — distinct from an empty string, which is an answer."""

_MACRO = re.compile(r"^<([^<>]*)>$")
"""A macro is only a macro when it is the WHOLE answer.

Brackets rather than bare capitals, because credential text is full of legitimate SCREAMING_CASE
— an `exerciseMode` of `ACT`, a status of `REVOKED` — and a wizard that swallowed those would be
unusable. `see <NOW> for details` is ordinary text and stays ordinary text.
"""

_ESCAPED = re.compile(r"^<<([^<>]*)>>$")
"""`<<NOW>>` is how somebody types a literal `<NOW>` on the day they need to."""

HELP = "?"
"""What to type at any prompt to be told what the field is, instead of answering it."""


@dataclass
class Ask:
    """What the wizard needs besides the schema: where to write, and who is asking."""

    console: object
    acting: str
    """The AID of the identifier being acted as — what `<ME>` stands for."""

    contacts: dict
    """Alias to AID, for `<@alias>`. Passed in rather than looked up here, so this module never
    reaches into a lockbox and stays a pure function of (schema, answers)."""

    clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc)
    """What `<NOW>` reads, injected so a test can pose a known instant."""


def asked(ask: Ask, shape) -> dict:
    """Every field the schema declares, as a person answered it."""
    return _object(ask, shape, path="", depth=0)


def _object(ask: Ask, fields, *, path: str, depth: int) -> dict:
    answers = {}
    for field in fields:
        got = _field(ask, field, path=_joined(path, field.name), depth=depth)
        if got is not SKIP:
            answers[field.name] = got
    return answers


def _field(ask: Ask, field, *, path: str, depth: int):
    """One field of any kind, or SKIP where the person left it out."""
    if field.refused is not None:
        # Named rather than guessed at. Asking for something heti could not describe would
        # collect an answer nobody can validate, and silence would hide that a field exists.
        _say(ask, depth, f"{safe(path)} — I can't ask for this one: {safe(field.refused)}.")
        _say(ask, depth, "  Anything the schema requires here will be missing, and issuing "
                         "will say so.")
        return SKIP
    if field.kind == "object":
        return _nested(ask, field, path=path, depth=depth)
    if field.kind == "array":
        return _list(ask, field, path=path, depth=depth)
    return _scalar(ask, field, path=path, depth=depth)


def _nested(ask: Ask, field, *, path: str, depth: int):
    """An object: walked straight through when required, offered first when it is not."""
    if not field.required:
        given = _line(ask, depth, f"{path} — fill this in? (blank to skip)")
        if not given:
            return SKIP
    _say(ask, depth, f"{safe(path)}:")
    return _object(ask, field.fields, path=path, depth=depth + 1)


def _list(ask: Ask, field, *, path: str, depth: int):
    """A list: how many, then that many, with the index in the path.

    The count is asked rather than discovered because a bounded loop is what a person can hold
    in their head, and because a wrong answer costs nothing — nothing anchors until the review
    step, and abandoning there is free.
    """
    while True:
        given = _line(ask, depth, f"{path} — how many?")
        if not given:
            return SKIP if not field.required else []
        if given.isdigit():
            break
        _say(ask, depth, "  That wants a number — how many entries the list should have, or "
                         "blank for none.")
    return [
        _entry(ask, field.item, path=f"{path}[{which}]", depth=depth + 1)
        for which in range(int(given))
    ]


def _entry(ask: Ask, item, *, path: str, depth: int):
    """One entry of a list. An omitted entry is an empty one: a list with a hole in it would
    be a different shape from the one the person asked for."""
    got = _field(ask, item, path=path, depth=depth)
    return "" if got is SKIP else got


def _scalar(ask: Ask, field, *, path: str, depth: int):
    """A value, with the schema's own words available and its own bounds advised on."""
    previous = None
    while True:
        given = _line(ask, depth, _prompt(field, path))
        if given == HELP:
            _explain(ask, field, path=path, depth=depth)
            continue
        if given == previous:
            # Said twice. The check is advisory and this is where it yields (@29fgxphv).
            return _read(ask, given)
        resolved = _substituted(ask, given)
        if resolved is None:
            _say(ask, depth, "  I don't know that one. `<NOW>`, `<ME>` and `<@alias>` are the "
                             "ones I know; type it again to use it as it stands.")
            previous = given
            continue
        if not resolved and not field.required:
            return SKIP
        complaint = _complaint(field, resolved)
        if complaint is None:
            return resolved
        _say(ask, depth, f"  {complaint}")
        _say(ask, depth, "  Type it again as it stands and I'll take it.")
        previous = given


def _prompt(field, path: str) -> str:
    """`path`, with the choices where there are few enough to show and the schema's own words
    left for `?` — a prompt that recited a description would bury the question in it."""
    shown = safe(path)
    if field.choices and len(field.choices) <= 4:
        return f"{shown} ({'/'.join(safe(choice) for choice in field.choices)})"
    return shown


def _explain(ask: Ask, field, *, path: str, depth: int) -> None:
    """What `?` prints: everything the schema says about this field, and nothing invented."""
    # One read of each, inside the filter. `if field.description:` would be a read the fitness
    # test counts as showing untrusted text raw — and it would be right to: a schema's own words
    # are somebody else's, whichever branch they are tested in.
    titled, described = safe(field.title or ""), safe(field.description or "")
    lines = [f"{safe(path)} — {titled or 'no title'}, "
             f"{safe(field.kind)}, {'required' if field.required else 'optional'}."]
    if described:
        lines.append(f"  {described}")
    if field.choices:
        lines.append(f"  One of: {', '.join(safe(choice) for choice in field.choices)}")
    for words, bound in (("at least", field.min_length), ("at most", field.max_length)):
        if bound is not None:
            lines.append(f"  {words} {bound} characters")
    for words, bound in (("not below", field.minimum), ("not above", field.maximum),
                         ("above", field.exclusive_minimum),
                         ("below", field.exclusive_maximum)):
        if bound is not None:
            lines.append(f"  {words} {bound}")
    if field.pattern:
        lines.append(f"  Matching {safe(field.pattern)}")
    for line in lines:
        _say(ask, depth, line)


def _substituted(ask: Ask, given: str):
    """The answer with a macro resolved, the answer itself, or None for a macro nobody knows."""
    escaped = _ESCAPED.match(given)
    if escaped:
        return f"<{escaped.group(1)}>"
    found = _MACRO.match(given)
    if not found:
        return given
    macro = found.group(1)
    if macro == "NOW":
        # keripy's own stamp shape, composed here rather than imported: nothing under
        # `heti.tui` reaches into keripy, and this is a format rather than a behaviour.
        return ask.clock().isoformat(timespec="microseconds")
    if macro == "ME":
        return ask.acting
    if macro.startswith("@"):
        return ask.contacts.get(macro[1:])
    return None


def _read(ask: Ask, given: str):
    """A second identical answer, taken as it stands — macros still resolve, since repeating
    `<NOW>` means the same thing twice rather than meaning the literal text."""
    resolved = _substituted(ask, given)
    return given if resolved is None else resolved


def _complaint(field, given: str) -> str | None:
    """What the schema says is wrong with this value, or None. Never a reason to refuse."""
    if field.required and not given:
        return "The schema asks for this one."
    # No `if not given: return None` here: an optional field left blank never reaches this
    # function — `_scalar` yields SKIP first — so the branch would be unreachable rather than
    # defensive, and an unreachable branch is a lie about what can happen.
    if field.choices and given not in field.choices:
        return f"The schema allows {', '.join(field.choices)}."
    if field.min_length is not None and len(given) < field.min_length:
        return f"The schema asks for at least {field.min_length} characters."
    if field.max_length is not None and len(given) > field.max_length:
        return f"The schema allows at most {field.max_length} characters."
    if field.pattern is not None:
        try:
            # `search`, never `fullmatch`: JSON Schema's `pattern` is UNANCHORED, and anchoring
            # it would refuse values the schema accepts — the one direction this may not take.
            matched = re.search(field.pattern, given)
        except re.error:
            # ECMA-262 is not Python's dialect. A pattern that will not compile here is one
            # this surface has no opinion about, not one it may fail somebody over.
            return None
        if not matched:
            return f"The schema asks for something matching {field.pattern}."
    return _numeric(field, given)


def _numeric(field, given: str) -> str | None:
    """The bounds, for a field the schema types as exactly a number."""
    if field.kind not in ("integer", "number"):
        return None
    try:
        value = int(given) if field.kind == "integer" else float(given)
    except ValueError:
        return f"The schema asks for {'a whole number' if field.kind == 'integer' else 'a number'}."
    for words, bound, wrong in (
        ("below", field.minimum, value < (field.minimum or 0)),
        ("above", field.maximum, value > (field.maximum or 0)),
        ("not above", field.exclusive_minimum, value <= (field.exclusive_minimum or 0)),
        ("not below", field.exclusive_maximum, value >= (field.exclusive_maximum or 0)),
    ):
        if bound is not None and wrong:
            return f"The schema asks for something {words} {bound}."
    return None


def _joined(path: str, name: str) -> str:
    return f"{path}.{name}" if path and name else (path or name)


def _line(ask: Ask, depth: int, prompt: str) -> str:
    return ask.console.ask(f"{'  ' * depth}{safe(prompt)}: ").strip()


def _say(ask: Ask, depth: int, words: str) -> None:
    ask.console.out.write(f"{'  ' * depth}{words}\n")
