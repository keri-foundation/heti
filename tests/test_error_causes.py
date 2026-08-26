"""Every ``cause`` heti writes fits on the screen that will show it.

Two bounds sit between a cause and a reader, and they do different jobs. ``bakobo.errors`` caps an
echoed argument as a **flood guard** — nothing may make a message unbounded, because values arrive
from the wire and messages get logged — and since it was raised to 1024 it no longer has any
opinion about prose. What decides whether a sentence survives is the display layer:
``register.reword`` runs every arg through ``safe``, which bounds a field at ``FIELD_CAP`` so no
single value can scroll an authoritative line off the screen. That is the bound this file measures
against, because it is the one that bites.

This is a real defect rather than a tidiness rule. Under the old 80-character cap it was hit three
times in one afternoon while the alias work was written, each time discovered by some other test
asserting on a word that had been silently cut off, and sixteen refusals across the repo were
already stopping mid-clause — usually just before the part naming the remedy, which is the half a
reader needs. Raising the cap fixed all sixteen at once; this keeps the next one from happening at
the layer where it now can.

Only literal causes are checked, because only they can be checked. A cause built from a value at
run time — a path, a name somebody typed — cannot be measured here; what those have instead is the
standing rule that the fixed words go first, so a clip lands on the value rather than on the
sentence.
"""

from __future__ import annotations

import ast
import pathlib

import pytest

import heti
from heti.tui.safe import FIELD_CAP

SRC = pathlib.Path(heti.__file__).parent

#: How much room a cause with a substitution in it leaves for what will be filled in. Measured on
#: the literal parts alone, since the value is not knowable here.
FILLED = 12


def sources() -> list[pathlib.Path]:
    return sorted(SRC.rglob("*.py"))


def literal_length(node: ast.AST) -> int | None:
    """How long a ``cause`` is, or ``None`` where it cannot be known without running it.

    A plain string is its own length. An f-string is the length of its literal parts plus room
    for what each substitution will contribute, since a cause whose fixed words alone overrun the
    cap is broken however short the value turns out to be.
    """
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return len(node.value)
    if isinstance(node, ast.JoinedStr):
        fixed = sum(len(part.value) for part in node.values
                    if isinstance(part, ast.Constant) and isinstance(part.value, str))
        return fixed + FILLED * sum(1 for part in node.values
                                    if isinstance(part, ast.FormattedValue))
    return None


def causes() -> list[tuple[str, int, int]]:
    """Every literal ``cause=`` heti passes to an error, with where it was written."""
    found = []
    for path in sources():
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            for word in node.keywords:
                if word.arg != "cause":
                    continue
                measured = literal_length(word.value)
                if measured is not None:
                    found.append((str(path.relative_to(SRC)), node.lineno, measured))
    return found


def test_there_are_causes_to_measure() -> None:
    """A vacuous check would pass forever after a refactor moved them all."""
    assert len(causes()) > 20


@pytest.mark.parametrize(("where", "line", "measured"), causes(),
                         ids=[f"{where}:{line}" for where, line, _ in causes()])
def test_a_cause_fits_in_what_an_error_will_show(where: str, line: int, measured: int) -> None:
    assert measured <= FIELD_CAP, (
        f"{where}:{line} writes a cause of {measured} characters, and a screen shows at most "
        f"{FIELD_CAP} of one field. What is past that never reaches the reader, and in a cause "
        f"it is usually the clause naming the remedy. Say it in fewer words, or move the shape "
        f"of the fix into the hint, which is not filled from values and is not clipped."
    )
