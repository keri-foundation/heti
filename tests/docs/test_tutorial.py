"""The tutorial runs exactly as written, and prints exactly what it says it prints (`this.i` @6qpdz60t).

``docs/tutorial.md`` is the first thing an outside Python developer reads after the README: one
credential's life between an issuer, a holder and a verifier, in Python. A tutorial like that rots
silently, so this test does not restate its steps. Its ``python`` fences are consecutive pieces of
one script — the first opens ``async def main()``, the last runs it — and the test joins them in
reading order and runs the result from the repository root, the way a reader who pasted every
block into one file would. Its ``text`` fences are what the script prints, and the test holds the
prose to them line for line, so a claim like "the verifier still says issued" cannot drift away
from what heti does.
"""

import contextlib
import io
import re
import tempfile
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
TUTORIAL = REPO / "docs" / "tutorial.md"
CONCEPTS = REPO / "docs" / "concepts.md"

PYTHON = re.compile(r"^```python\n(.*?)^```$", re.MULTILINE | re.DOTALL)
OUTPUT = re.compile(r"^```text\n(.*?)^```$", re.MULTILINE | re.DOTALL)
CONCEPT_LINK = re.compile(r"\(concepts\.md#([a-z0-9-]+)\)")


def _text() -> str:
    return TUTORIAL.read_text(encoding="utf-8")


def _script() -> str:
    """The tutorial's python fences, joined in reading order into the one script they make up."""
    return "".join(PYTHON.findall(_text()))


def _promised() -> list[str]:
    """Every line the tutorial says the script prints, in order."""
    return [line for block in OUTPUT.findall(_text()) for line in block.splitlines()]


def _anchors(markdown: str) -> set[str]:
    """GitHub's anchors for a document's headings: lowercase, punctuation dropped, spaces to hyphens."""
    headings = re.findall(r"^#{1,6} (.+)$", markdown, re.MULTILINE)
    return {re.sub(r"[^a-z0-9 -]", "", heading.lower()).replace(" ", "-") for heading in headings}


@pytest.fixture
def printed(tmp_path, monkeypatch):
    """What the whole script prints when it is run the way a reader runs it."""
    monkeypatch.chdir(REPO)
    # The tutorial puts its lockboxes under tempfile.mkdtemp(); pin that here so they land in tmp_path.
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        exec(compile(_script(), TUTORIAL.name, "exec"), {"__name__": "__main__"})
    return out.getvalue()


def test_the_tutorial_has_steps_to_run():
    assert len(PYTHON.findall(_text())) >= 8


def test_the_steps_are_one_script_with_one_event_loop():
    script = _script()
    compile(script, TUTORIAL.name, "exec")
    assert script.count("async def main()") == 1
    assert script.count("asyncio.run(") == 1
    assert script.rstrip().endswith("asyncio.run(main())")


def test_it_uses_the_example_schema_rather_than_a_copy_of_it():
    assert "docs/examples/schemas/membership.json" in _script()


def test_every_concept_it_links_to_is_defined():
    linked = set(CONCEPT_LINK.findall(_text()))
    assert linked, "the tutorial should say what each step means, by linking the concept"
    assert linked <= _anchors(CONCEPTS.read_text(encoding="utf-8"))


def test_it_prints_exactly_what_the_prose_says_it_prints(printed):
    assert printed.splitlines() == _promised()


def test_the_lockboxes_live_where_the_script_put_them(printed, tmp_path):
    assert {path.name for path in tmp_path.glob("*/*")} == {"issuer", "holder", "verifier"}

