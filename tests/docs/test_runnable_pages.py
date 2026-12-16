"""Every page that says it runs does run, as written, and prints exactly what it says it prints.

A how-to page whose code has stopped working teaches the reader that the docs cannot be trusted,
and nothing about the page itself shows that it has happened. So a page that shows code opts in
by carrying this comment on a line of its own:

    <!-- runs: tests/docs/test_runnable_pages.py -->

Its ``python`` fences are then consecutive pieces of one script, in reading order. The test joins
them, runs the result from the repository root the way a reader who pasted every block into one
file would, and holds what it prints to the page's ``text`` fences, line for line. A page can put
``assert`` lines in its code, and they are checked too, so a sentence such as "the verifier now
refuses" is a claim the suite tests rather than one the author remembered to check.

Anything the script needs has to be on the page, because nothing else is in its namespace.
"""

import contextlib
import io
import tempfile

import pytest

from . import pages

MARK = "<!-- runs: tests/docs/test_runnable_pages.py -->"


def _runnable():
    return [page for page in pages.reader_pages() if MARK in pages.text(page).splitlines()]


def _script(page) -> str:
    return "".join(pages.fences(page, "python"))


def _promised(page) -> list[str]:
    return [line for block in pages.fences(page, "text") for line in block.splitlines()]


@pytest.mark.parametrize("page", _runnable(), ids=pages.name)
def test_a_runnable_page_prints_what_it_says(page, tmp_path, monkeypatch):
    monkeypatch.chdir(pages.REPO)
    # A page puts its lockboxes under tempfile.mkdtemp(); pin that here so they land in tmp_path.
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        exec(compile(_script(page), pages.name(page), "exec"), {"__name__": "__main__"})
    assert out.getvalue().splitlines() == _promised(page)


@pytest.mark.parametrize("page", _runnable(), ids=pages.name)
def test_a_runnable_page_has_code_and_says_what_it_prints(page):
    assert _script(page).strip(), "a page that says it runs shows no python"
    assert _promised(page), "a runnable page shows what its code prints, so a reader can compare"
