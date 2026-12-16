"""``docs/why-heti.md`` measures what it claims, and the measurement cannot drift.

The page sets two versions of the tutorial side by side: one in heti, one in raw keripy. Its
``python heti`` fences are consecutive pieces of one script and its ``python keripy`` fences of
another. The test joins each in reading order and runs it, and holds what it prints to the page's
``text`` fences: ``text both`` lines are promised by both scripts, ``text heti`` and ``text keripy``
by one. The keripy script runs in a process of its own through ``keripy_witnesses.py``, because
importing heti replaces keripy functions and the page claims to show keripy as it behaves alone.

The page's table of line counts is checked against the fences it summarizes, and the claims in its
"What the keripy version accepts" section are measured by ``keripy_measures.py``.
"""

import contextlib
import io
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
PAGE = REPO / "docs" / "why-heti.md"
HERE = Path(__file__).resolve().parent
RUNNER = HERE / "keripy_witnesses.py"
MEASURES = HERE / "keripy_measures.py"

FENCE = re.compile(r"^```(python|text) (heti|keripy|both)\n(.*?)^```$", re.MULTILINE | re.DOTALL)
SECTION = re.compile(r"^## (.+)$", re.MULTILINE)
ROW = re.compile(r"^\| ([^|]+?) \| (\d+) \| (\d+) \|$", re.MULTILINE)
LINK = re.compile(r"\]\(([^)#]*)(?:#([^)]*))?\)")


def _text() -> str:
    return PAGE.read_text(encoding="utf-8")


def _fences(language: str, side: str) -> list[str]:
    return [body for kind, who, body in FENCE.findall(_text()) if kind == language and who == side]


def _script(side: str) -> str:
    return "".join(_fences("python", side))


def _promised(side: str) -> list[str]:
    """Every line the page says ``side``'s script prints, in reading order."""
    lines = []
    for kind, who, body in FENCE.findall(_text()):
        if kind == "text" and who in (side, "both"):
            lines.extend(body.splitlines())
    return lines


def _counted(body: str) -> int:
    """Lines that are neither blank nor comments: what the page means by a line."""
    return sum(1 for line in body.splitlines() if line.strip() and not line.strip().startswith("#"))


def _sections() -> dict[str, tuple[int, int]]:
    """Each section's heading, with the counted lines of its heti and keripy fences."""
    text, counts = _text(), {}
    headings = list(SECTION.finditer(text))
    for which, heading in enumerate(headings):
        end = headings[which + 1].start() if which + 1 < len(headings) else len(text)
        body = text[heading.end():end]
        fences = FENCE.findall(body)
        heti = sum(_counted(code) for kind, who, code in fences if (kind, who) == ("python", "heti"))
        keripy = sum(_counted(code) for kind, who, code in fences
                     if (kind, who) == ("python", "keripy"))
        if heti or keripy:
            counts[heading.group(1)] = (heti, keripy)
    return counts


def _run_keripy(script: str, tmp_path: Path) -> str:
    path = tmp_path / "keripy_version.py"
    path.write_text(script, encoding="utf-8")
    done = subprocess.run([sys.executable, str(RUNNER), str(path)], cwd=REPO,
                          capture_output=True, text=True, timeout=300)
    assert done.returncode == 0, done.stderr[-4000:]
    return done.stdout


@pytest.fixture
def heti_printed(tmp_path, monkeypatch):
    monkeypatch.chdir(REPO)
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        exec(compile(_script("heti"), PAGE.name, "exec"), {"__name__": "__main__"})
    return out.getvalue()


def test_each_side_is_one_script_with_one_event_loop():
    for side in ("heti", "keripy"):
        script = _script(side)
        compile(script, f"{PAGE.name} ({side})", "exec")
        assert script.count("async def main()") == 1
        assert script.rstrip().endswith("asyncio.run(main())")


def test_every_section_with_code_shows_both_sides():
    for heading, (heti, keripy) in _sections().items():
        assert heti and keripy, f"section {heading!r} shows only one side"


def test_the_keripy_side_imports_nothing_of_heti_but_its_witnesses():
    imports = re.findall(r"^(?:from|import) (\S+)", _script("keripy"), re.MULTILINE)
    assert [name for name in imports if name.startswith("heti")] == ["heti.testing"]
    assert "from heti.testing import TemporaryWitnesses\n" in _script("keripy")


def test_the_table_counts_what_the_fences_hold():
    rows = {label: (int(heti), int(keripy)) for label, heti, keripy in ROW.findall(_text())}
    total = rows.pop("Total")
    sections = _sections()
    assert rows == sections
    assert total == tuple(map(sum, zip(*sections.values())))


def test_the_heti_side_prints_what_the_page_says(heti_printed):
    assert heti_printed.splitlines() == _promised("heti")


def test_the_keripy_side_prints_what_the_page_says_with_keripy_alone(tmp_path):
    assert _run_keripy(_script("keripy"), tmp_path).splitlines() == _promised("keripy")


def test_what_keripy_accepts_is_measured(tmp_path):
    setup = _fences("python", "keripy")[0]
    assert setup.rstrip().endswith("async def main():")
    script = (setup.rstrip()[:-len("async def main():")] + MEASURES.read_text(encoding="utf-8")
              + "\n\nasyncio.run(measure())\n")
    assert _run_keripy(script, tmp_path).splitlines() == [
        "the next private key, read with the passcode alone, matches the commitment: True",
        "Schemer.verify refuses a role the schema does not allow",
        "keripy's IPEX handler accepted the grant of it: True",
    ]


def _anchors(markdown: str) -> set[str]:
    """GitHub's anchors for a document's headings: lowercase, punctuation dropped, spaces to hyphens."""
    headings = re.findall(r"^#{1,6} (.+)$", markdown, re.MULTILINE)
    return {re.sub(r"[^a-z0-9 -]", "", heading.lower()).replace(" ", "-") for heading in headings}


def test_every_link_on_the_page_resolves():
    for target, anchor in LINK.findall(_text()):
        if target.startswith("http"):
            continue
        path = (PAGE.parent / target) if target else PAGE
        assert path.exists(), f"{target} does not exist"
        if anchor and path.suffix == ".md":
            assert anchor in _anchors(path.read_text(encoding="utf-8")), f"{target}#{anchor}"
