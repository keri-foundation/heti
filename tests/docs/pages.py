"""What the documentation tests share: which pages a reader sees, and how to take a page apart.

A *reader page* is one a heti user reads: the README, which is the site's home page, and every
markdown file under ``docs/`` except the working papers in ``docs/history/``. Those papers record
how heti was built and are not held to the rules a reader page is.
"""

import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
DOCS = REPO / "docs"
HISTORY = DOCS / "history"

FENCE = re.compile(r"^```([^\n]*)\n(.*?)^```$", re.MULTILINE | re.DOTALL)
"""A fenced block: its info string, then its body."""

HEADING = re.compile(r"^#{1,6} (.+)$", re.MULTILINE)


def reader_pages() -> list[Path]:
    """Every page a reader sees, README first, then ``docs/`` in path order."""
    pages = [path for path in sorted(DOCS.rglob("*.md")) if HISTORY not in path.parents]
    return [REPO / "README.md", *pages]


def name(page: Path) -> str:
    """A page's path from the repository root, which is how a failure names it."""
    return str(page.relative_to(REPO))


def text(page: Path) -> str:
    return page.read_text(encoding="utf-8")


def prose(page: Path) -> str:
    """The page with its fenced blocks removed: what is written as sentences, not as code."""
    return FENCE.sub("", text(page))


def fences(page: Path, language: str) -> list[str]:
    """The bodies of the page's fences whose info string is exactly ``language``, in reading order."""
    return [body for info, body in FENCE.findall(text(page)) if info.strip() == language]


def anchors(page: Path) -> set[str]:
    """The anchors a heading on the page can be linked by, as GitHub and the site both make them:
    lowercase, punctuation dropped, spaces turned into hyphens."""
    return {
        re.sub(r"[^a-z0-9 _-]", "", heading.lower()).replace(" ", "-")
        for heading in HEADING.findall(FENCE.sub("", text(page)))
    }
