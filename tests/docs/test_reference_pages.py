"""The reference pages are generated from the code, and must match what the code now says.

``scripts/docs-reference`` writes ``docs/reference/api.md``, ``errors.md`` and
``terminal-commands.md`` from the public signatures, docstrings, error codes and terminal commands.
A change to any of those fails this test until the script has been run again, so the reference can
never describe a version of heti other than the one it ships with.
"""

import importlib.machinery
import importlib.util

import pytest

from . import pages

SCRIPT = pages.REPO / "scripts" / "docs-reference"


def _generator():
    loader = importlib.machinery.SourceFileLoader("docs_reference", str(SCRIPT))
    spec = importlib.util.spec_from_loader("docs_reference", loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


GENERATOR = _generator()


@pytest.mark.parametrize("name", sorted(GENERATOR.PAGES))
def test_a_reference_page_matches_the_code(name):
    on_disk = (GENERATOR.REFERENCE / name).read_text(encoding="utf-8")
    assert on_disk == GENERATOR.PAGES[name](), (
        f"docs/reference/{name} is out of date; run `uv run python scripts/docs-reference`"
    )


def test_every_hand_written_summary_names_something_that_exists():
    stale = []
    for qualified in GENERATOR.SUMMARIES:
        module, _, rest = qualified.partition(".")
        for split in range(qualified.count("."), 0, -1):
            parts = qualified.split(".")
            try:
                owner = importlib.import_module(".".join(parts[:split]))
            except ImportError:
                continue
            for attribute in parts[split:]:
                owner = getattr(owner, attribute, None)
            if owner is None:
                stale.append(qualified)
            break
    assert not stale, f"scripts/docs-reference describes names the code no longer has: {stale}"
