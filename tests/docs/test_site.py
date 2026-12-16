"""Every reader page can be found: from the GitHub index, and from the site's navigation.

``docs/README.md`` is the index a reader sees on GitHub, and the ``nav`` in ``zensical.toml`` is
the one they see on the site. A page missing from either exists only for whoever already knows its
path, so a page added under ``docs/`` without being listed fails here.
"""

import importlib.machinery
import importlib.util
import re
import tomllib

from . import pages

ZENSICAL = pages.REPO / "zensical.toml"
SCRIPT = pages.REPO / "scripts" / "site-source"


def _site_source():
    loader = importlib.machinery.SourceFileLoader("site_source", str(SCRIPT))
    spec = importlib.util.spec_from_loader("site_source", loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


SITE = _site_source()


def _nav(entries):
    for entry in entries:
        for value in entry.values():
            if isinstance(value, list):
                yield from _nav(value)
            else:
                yield value


def _listed_pages():
    """Every reader page except the two indexes themselves, by its path under docs/."""
    return {
        page.relative_to(pages.DOCS).as_posix()
        for page in pages.reader_pages()
        if page not in (pages.REPO / "README.md", pages.DOCS / "README.md")
    }


def test_every_reader_page_is_in_the_site_navigation():
    navigation = set(_nav(tomllib.loads(ZENSICAL.read_text(encoding="utf-8"))["project"]["nav"]))
    assert _listed_pages() - navigation == set()
    assert {"index.md", "contents.md"} <= navigation


def test_the_site_navigation_names_no_page_that_does_not_exist():
    navigation = set(_nav(tomllib.loads(ZENSICAL.read_text(encoding="utf-8"))["project"]["nav"]))
    assert navigation - _listed_pages() - {"index.md", "contents.md"} == set()


def test_every_reader_page_is_in_the_docs_index():
    index = pages.DOCS / "README.md"
    linked = {target.partition("#")[0] for target in re.findall(r"\]\(([^)\s]+)\)",
                                                                 pages.prose(index))}
    assert _listed_pages() - linked == set()


def test_the_site_carries_no_history_page():
    assert not [name for name in SITE.published().values() if name.startswith("history/")]


def test_a_link_to_an_unpublished_file_points_at_github():
    source = pages.DOCS / "guides" / "deploying.md"
    text = "[the contributing guide](../../CONTRIBUTING.md) and [the README](../../README.md)"
    rewritten = SITE.rewrite(text, source, SITE.published())
    assert rewritten == ("[the contributing guide](https://github.com/keri-foundation/heti/blob/main/"
                         "CONTRIBUTING.md) and [the README](../index.md)")


def test_a_link_inside_a_code_block_is_left_alone():
    source = pages.DOCS / "guides" / "deploying.md"
    text = "```text\n[x](../../CONTRIBUTING.md)\n```\n"
    assert SITE.rewrite(text, source, SITE.published()) == text
