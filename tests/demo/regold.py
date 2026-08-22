"""Regenerate `docs/demo-transcript.txt`, from two runs that agree, or refuse to.

    uv run python tests/demo/regold.py

The golden transcript is generated rather than written, so regenerating it is a procedure
rather than an edit — and tick `2prv` records what happened while that procedure lived nowhere:
every session that changed a screen re-derived it in /tmp and got it wrong, twice in two days,
in one of two ways.

**Once is not evidence.** A single run reporting `surprises=()` and `residue=()` says the run
went as the story meant and the scrub found nothing it recognised. It says nothing about
whether a second run would produce the same bytes, which is the property the suite depends on.
So this performs the demo twice, into two homes, and writes nothing unless the two agree.

**Raw bytes are the wrong comparison.** A multisig roster is sorted by its members'
identifiers, which are fresh key material every run — so Alice and Bob swap places between
runs, and no scrub can fix that, because it is an *order* rather than a value. Two honest runs
therefore differ in raw bytes for a reason that says nothing about the change. The comparison
here is `tests/demo/test_demo.py`'s own `comparable`, imported rather than copied: a
regenerator with its own normalisation can drift from the suite's and write a golden the suite
then rejects, which is the same defect one layer along.

The decision is separated from the performing on purpose. `regold` is a function of two
finished runs, so the suite can drive its refusals in milliseconds; only `main` needs witnesses
and minutes.
"""

from __future__ import annotations

import asyncio
import difflib
import sys
import tempfile
import time
from pathlib import Path

from heti.demo import run as demo_run

try:  # imported as `demo.regold`, the way pytest loads this package
    from .test_demo import GOLDEN, comparable
except ImportError:  # run as a script, where there is no package to be relative to
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from test_demo import GOLDEN, comparable


def regold(first, second, golden: Path, *, say=print) -> int:
    """Write `golden` from `first` only if both runs are clean and say the same thing.

    Takes what it needs of a :class:`heti.demo.run.Performance` — `scrubbed`, `surprises`,
    `residue` — rather than the class, so the refusals can be tested without a witness.

    Returns a process exit code: 0 if the golden is now right, 1 if this run was not allowed to
    decide that. Every refusal says which of the three it is, because "regold failed" sends the
    next person back to re-derive the procedure, which is the thing this file is here to stop.
    """
    for label, run in (("a", first), ("b", second)):
        say(f"[{label}] surprises={run.surprises}")
        say(f"[{label}] residue={run.residue}")

    unclean = [label for label, run in (("a", first), ("b", second))
               if run.surprises or run.residue]
    if unclean:
        say(f"run {' and '.join(unclean)} did not come out clean — golden NOT written.")
        say("A surprise is a line the story meant to succeed and did not; residue is a value "
            "the scrub failed to take out. Fix the demo, not the golden.")
        return 1

    difference = list(difflib.unified_diff(
        comparable(first.scrubbed).splitlines(keepends=True),
        comparable(second.scrubbed).splitlines(keepends=True),
        fromfile="run a", tofile="run b",
    ))
    if difference:
        say("The two runs disagree beyond roster order — golden NOT written.")
        say("".join(difference))
        return 1
    say("The two runs agree, roster order normalised.")

    if golden.exists() and comparable(golden.read_text()) == comparable(first.scrubbed):
        say(f"{golden} already says this — left exactly as it was.")
        return 0

    golden.write_text(first.scrubbed)
    say(f"{golden} rewritten. Read the diff before committing it: a changed screen is a "
        "decision, not a side effect.")
    return 0


async def _once(label: str):
    """One whole demo, in a home of its own that goes away with it."""
    began = time.monotonic()
    print(f"[{label}] performing…", flush=True)
    with tempfile.TemporaryDirectory(
        prefix=f"heti-regold-{label}-", ignore_cleanup_errors=True
    ) as home:
        performance = await demo_run.perform(home=home)
    print(f"[{label}] done in {time.monotonic() - began:.0f}s", flush=True)
    return performance


async def main() -> int:
    return regold(await _once("a"), await _once("b"), GOLDEN)


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
