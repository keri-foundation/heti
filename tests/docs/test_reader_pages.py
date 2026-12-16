"""The pages a heti user reads stay readable by someone with no project context, and stay true to the code.

heti's docs were once written as one development session's notes to the next: decision ids from
``this.i``, tick marks, section numbers of other files, private references and the names of
projects a reader has never heard of. A reader can follow none of them (``this.i`` @587u3nkp).
These tests keep that vocabulary out of every reader page, and keep what the pages name in
backticks, the links between them and the error codes they quote, pointing at things that exist.

What they cannot check is whether a sentence is true. Pages that show code run in
``test_runnable_pages.py``; for the rest, ``tools/cold-read/`` is the check.
"""

import dataclasses
import importlib
import re
from pathlib import Path

import pytest

from . import pages

PUBLIC_MODULES = (
    "heti.ephemeral",
    "heti.anchored.consume",
    "heti.anchored.produce",
    "heti.offline",
    "heti.testing",
)

URL = re.compile(r"https?://[^\s)>\]]+")
CODE_SPAN = re.compile(r"`([^`\n]+)`")
LINK = re.compile(r"\]\(([^)\s]+)\)")

INTERNAL = {
    "a this.i decision id": re.compile(r"(?<![\w.@])@(?=[a-z0-9]*\d)[a-z0-9]{6,12}\b"),
    "a tick mark": re.compile(r"(?<![\w~])~[2-7][a-z2-7]{3}\b"),
    "a tick id": re.compile(r"\btick `?[2-7][a-z2-7]{3}\b"),
    "a section number of another file": re.compile(r"§"),
    "a reference the reader cannot see": re.compile(r"\[private reference\]"),
    "the name of a project the reader has not met": re.compile(
        r"\b(?:imbu|cesrview|stewards?|tranches?|Utah|upstream-ledger|keri-bench)\b"
    ),
    "the name of heti's former maintainer, outside the error class": re.compile(r"\bBakobo\b(?!Error)"),
    "a word from heti's design records": re.compile(r"\badjudicated\b"),
    "a path to a review the reader cannot see": re.compile(r"\breviews/"),
}

# The decision record is named, once, by the pages for people working on heti itself.
MAY_NAME_THIS_I = {pages.DOCS / "design" / "rationale.md", pages.DOCS / "README.md"}

# The one page that explains where the fork and the error library come from, which needs the name.
MAY_NAME_THE_FORMER_MAINTAINER = {pages.DOCS / "installing.md"}


def _public() -> dict[str, object]:
    names = {}
    for module_name in PUBLIC_MODULES:
        module = importlib.import_module(module_name)
        for attribute in module.__all__:
            names[attribute] = getattr(module, attribute)
    return names


PUBLIC = _public()


def _has(owner, attribute: str) -> bool:
    if hasattr(owner, attribute):
        return True
    return dataclasses.is_dataclass(owner) and attribute in {f.name for f in dataclasses.fields(owner)}


def _resolves(dotted: str) -> bool:
    """Whether ``heti.x.y`` names a module, or an attribute of one, that exists."""
    parts = dotted.split(".")
    for split in range(len(parts), 0, -1):
        try:
            target = importlib.import_module(".".join(parts[:split]))
        except ImportError:
            continue
        for attribute in parts[split:]:
            if not _has(target, attribute):
                return False
            target = getattr(target, attribute, None)
        return True
    return False


def _without_urls(page: Path) -> str:
    return URL.sub("", pages.prose(page))


@pytest.mark.parametrize("page", pages.reader_pages(), ids=pages.name)
@pytest.mark.parametrize("what", sorted(INTERNAL))
def test_a_reader_page_carries_no_internal_reference(page, what):
    if what.startswith("the name of heti's former maintainer") and \
            page in MAY_NAME_THE_FORMER_MAINTAINER:
        return
    found = INTERNAL[what].findall(_without_urls(page))
    assert not found, f"{pages.name(page)} contains {what}: {found}"


@pytest.mark.parametrize("page", pages.reader_pages(), ids=pages.name)
def test_only_the_contributor_pages_name_the_decision_record(page):
    if page in MAY_NAME_THIS_I:
        return
    assert "this.i" not in _without_urls(page), (
        f"{pages.name(page)} names this.i; a reader page says what was decided, and the design "
        "pages are the ones that point at the record"
    )


@pytest.mark.parametrize("page", pages.reader_pages(), ids=pages.name)
def test_every_api_name_in_the_prose_exists(page):
    missing = []
    for span in CODE_SPAN.findall(pages.prose(page)):
        span = span.split("(")[0].rstrip("=")
        if re.fullmatch(r"heti(?:\.\w+)+", span):
            if not _resolves(span):
                missing.append(span)
            continue
        match = re.fullmatch(r"([A-Z]\w+)((?:\.\w+)+)", span)
        if match and match.group(1) in PUBLIC:
            owner = PUBLIC[match.group(1)]
            for attribute in match.group(2).split(".")[1:]:
                if not _has(owner, attribute):
                    missing.append(span)
                    break
                owner = getattr(owner, attribute, None)
    assert not missing, f"{pages.name(page)} names things the code no longer has: {missing}"


@pytest.mark.parametrize("page", pages.reader_pages(), ids=pages.name)
def test_every_link_to_another_page_lands(page):
    broken = []
    for target in LINK.findall(pages.prose(page)):
        if URL.match(target) or target.startswith("mailto:"):
            continue
        path, _, anchor = target.partition("#")
        landing = (page.parent / path).resolve() if path else page
        if not landing.exists():
            broken.append(target)
        elif anchor and landing.suffix == ".md" and anchor not in pages.anchors(landing):
            broken.append(target)
    assert not broken, f"{pages.name(page)} links to things that are not there: {broken}"


ERROR_CODE = re.compile(r"(?<![\w.])[ew](?:\.[a-z0-9]+(?:-[a-z0-9]+)*)+\.[fr](?![\w-])")

# Every module that declares an ErrorCode. A new one is caught by the test below, which compares
# this list with a scan of the source for `ErrorCode(`.
ERROR_MODULES = (
    "heti.anchored.errors",
    "heti.anchored.produce.errors",
    "heti.anchored.produce.facets",
    "heti.anchored.interop.keri1",
    "heti.ephemeral.errors",
    "heti.offline.errors",
    "heti.config",
    "heti.tui.errors",
)


def _catalog() -> dict[str, object]:
    from heti.errors import ErrorCode

    found = {}
    for module in ERROR_MODULES:
        for value in vars(importlib.import_module(module)).values():
            if isinstance(value, ErrorCode):
                found[value.code] = value
    return found


CATALOG = _catalog()


def test_the_error_modules_are_every_module_that_declares_a_code():
    source = pages.REPO / "src"
    declaring = {
        ".".join(path.relative_to(source).with_suffix("").parts)
        for path in source.rglob("*.py")
        if re.search(r"\bErrorCode\(", path.read_text(encoding="utf-8"))
    }
    assert declaring == set(ERROR_MODULES)


@pytest.mark.parametrize("page", pages.reader_pages(), ids=pages.name)
def test_every_error_code_in_a_page_exists(page):
    text = pages.text(page)
    named = {span for span in CODE_SPAN.findall(text) if ERROR_CODE.fullmatch(span)}
    for language in ("text", "python", "py"):
        for fence in pages.fences(page, language):
            named |= {code for code in ERROR_CODE.findall(fence) if "*" not in code}
    missing = sorted(
        code for code in named
        if code not in CATALOG and not _is_a_pattern_in_use(code, text)
    )
    assert not missing, f"{pages.name(page)} names error codes heti does not have: {missing}"


def _is_a_pattern_in_use(code: str, text: str) -> bool:
    """A class or shape handed to is_a / is_like is not itself a leaf code."""
    return f'is_a("{code}")' in text or f'is_like("{code}")' in text
