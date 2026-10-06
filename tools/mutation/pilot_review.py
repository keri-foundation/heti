#!/usr/bin/env python3
"""Evaluate the two-week mutation pilot once, as an email, and then never again.

Scheduled by cron/mutation-pilot-review.cron daily from 2026-10-19 to 2026-10-25; cron mails
whatever this prints. Once a review is complete it writes
~/.local/state/mutation-pilot-review.done, and with that file present it exits silently, so it
mails one complete review and no more. A
review is incomplete when a repo's runs cannot be listed or a successful run's artifact cannot
be downloaded, which may be GitHub having a bad day: that review still goes out, says so, and
leaves the marker unwritten so the next day tries again. On the last scheduled day it is final
whatever it found. A run that failed or was cancelled, and so uploaded nothing, and an artifact
holding a missing or malformed report, are noted for that night and do not hold the review
open, since waiting a day changes neither.

What it does: downloads every mutation-report artifact from bakobo/heti's and bakobo/utina's
mutation.yml runs since 2026-10-06, and prints one row per repo per night (modules mutated,
mutants, killed, behavioural and string-only survivors, runtime, whether the 300-minute budget
ran out), reading each report at most shared.MAX_REPORT_BYTES, then the open and closed
mutation-survivor ticks in each repo's ledger. It hands that
table to ``claude -p`` on stdin with every tool and MCP server turned off, so the model sees the
numbers and nothing else, and prints its evaluation after the table. If claude fails, the table
still goes out with a line saying so.
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import shared  # a sibling script, not a package: stdlib only, since cron runs the system Python
from shared import BEHAVIOURAL, STRING_ONLY, UnreadableReportError, classify

ORG = "bakobo"
REPOS = ("heti", "utina")
SINCE = "2026-10-06"
WORKFLOW = "mutation.yml"
ARTIFACT = "mutation-report"
TAG = "mutation-survivor"
LAST_DAY = "2026-10-25"
RETRY = "This review is incomplete, so it will run again tomorrow at the same time."
GIVING_UP = ("Some results could not be fetched, but this was the last scheduled day, so this "
             "review is final.")
COLUMNS = ("repo", "night", "event", "modules", "mutants", "killed", "behavioural",
           "string-only", "minutes", "budget-out")
PROMPT = (
    "Below on stdin are the results of a two-week mutation-testing pilot in two Python repos "
    "that already enforce 100% branch coverage. Each row is one nightly run over the modules "
    "the default branch changed in the previous seven days, with a 300-minute budget. "
    "'Behavioural' survivors change what code does and were filed as tech-debt ticks for a "
    "person to triage; 'string-only' survivors only changed the text of a string literal and "
    "were counted, not ticked. The tick counts show how many were triaged: closed ticks were "
    "dismissed or fixed, open ones are untriaged. Write a short evaluation, plain text, under "
    "250 words: how many behavioural survivors look like real test gaps (say plainly when the "
    "numbers cannot tell you), what the runs cost against the budget, how much of the output "
    "was noise, and a recommendation, yes or no with reasons, on rolling the pilot out to "
    "other Bakobo repos. Do not invent numbers that are not in the table."
)


def sh(argv: list[str], stdin: str | None = None, cwd: str | None = None) -> str:
    return subprocess.run(argv, input=stdin, cwd=cwd, capture_output=True, text=True,
                          check=True).stdout


def find(name: str) -> str:
    """The executable, looking in ~/.local/bin as well: cron's PATH does not include it."""
    path = os.environ.get("PATH", "") + os.pathsep + str(Path.home() / ".local" / "bin")
    return shutil.which(name, path=path) or name


def why(error: Exception) -> str:
    if isinstance(error, subprocess.CalledProcessError):
        text = (error.stderr or "").strip() or f"exit {error.returncode}"
        return text.splitlines()[0]
    if isinstance(error, OSError):
        return f"{error.strerror}: {error.filename}"
    return f"{type(error).__name__}: {error}"


def stamp(value: str) -> datetime.datetime:
    return datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))


def night(gh: str, repo: str, run: dict,
          scratch: Path) -> tuple[list[str] | None, str | None, bool]:
    """(row, None, False) for a usable report; (None, note, retry) for a run without one.

    ``retry`` is true only when trying again tomorrow could help: a successful run whose
    artifact would not download.
    """
    started = run["startedAt"] or run["updatedAt"]
    date = started[:10]
    label = f"{repo} {date} run {run['databaseId']} ({run['conclusion']})"
    into = scratch / repo / str(run["databaseId"])
    try:
        sh([gh, "run", "download", str(run["databaseId"]), "--repo", f"{ORG}/{repo}", "--name",
            ARTIFACT, "--dir", str(into)])
    except OSError as error:  # gh itself could not be run: tomorrow it may be
        return None, f"{label}: no report: {why(error)}", True
    except subprocess.CalledProcessError as error:
        return None, f"{label}: no report: {why(error)}", run["conclusion"] == "success"
    path = into / "mutation-report.json"
    if not path.is_file():
        return None, f"{label}: the artifact holds no mutation-report.json", False
    try:
        data = shared.read_report(path)
    except UnreadableReportError as error:
        return None, f"{label}: {error}", False
    try:
        return row(repo, date, run, started, data), None, False
    except _Failed as failure:
        return None, f"{label}: the run itself failed: {failure}", False
    except (AttributeError, KeyError, TypeError, ValueError) as error:
        kind = type(error).__name__
        return None, f"{label}: the report is malformed ({kind}: {error})", False


class _Failed(Exception):
    """The report says its own run failed."""


def row(repo: str, date: str, run: dict, started: str, data: dict) -> list[str]:
    if data.get("failure"):
        raise _Failed(data["failure"].splitlines()[0])
    classes = data.get("classes")
    if classes is None:
        found = [classify(s["mutation"]["removed"], s["mutation"]["added"],
                          s.get("message_sink")) for s in data["survivors"]]
        classes = {kind: found.count(kind) for kind in (BEHAVIOURAL, STRING_ONLY)}
    minutes = int((stamp(run["updatedAt"]) - stamp(started)).total_seconds() // 60)
    counts = data["counts"]
    return [repo, date, run["event"], str(len(data["modules"])), str(sum(counts.values())),
            str(counts.get("killed", 0)), str(classes[BEHAVIOURAL]), str(classes[STRING_ONLY]),
            str(minutes), "no" if data["complete"] else "yes"]


def ledger(tick: str, root: Path, repo: str) -> str:
    try:
        out = sh([tick, "ls", "--all", "--tag", TAG], cwd=str(root / repo))
    except subprocess.CalledProcessError as error:
        return f"{repo}: ledger unreadable ({why(error)})"
    lines = [line for line in out.splitlines() if line.strip() and line != "(no ticks)"]
    closed = sum(line.endswith("(closed)") for line in lines)
    return f"{repo}: {len(lines) - closed} open, {closed} closed"


RUN_FIELDS = (("databaseId", int), ("event", str), ("conclusion", (str, type(None))),
              ("startedAt", (str, type(None))), ("updatedAt", str))


def run_list(text: str) -> list[dict]:
    """gh's run list, or ValueError if it is not a list of runs with the fields asked for."""
    runs = json.loads(text)
    if not isinstance(runs, list):
        raise ValueError(f"the run list is a {type(runs).__name__}, not a list")
    for run in runs:
        if not isinstance(run, dict) or not all(
                isinstance(run.get(key), kinds) and not isinstance(run.get(key), bool)
                for key, kinds in RUN_FIELDS):
            raise ValueError(f"a run in the list lacks the fields asked for: {run!r:.200}")
    return runs


def table(gh: str, tick: str, root: Path) -> tuple[str, bool]:
    """The stats as text, and whether anything that might be fetched tomorrow was missing."""
    rows: list[list[str]] = []
    notes: list[str] = []
    retry = False
    with tempfile.TemporaryDirectory() as scratch:
        for repo in REPOS:
            try:
                runs = run_list(sh([
                    gh, "run", "list", "--repo", f"{ORG}/{repo}", "--workflow", WORKFLOW,
                    "--created", f">={SINCE}", "--limit", "200", "--json",
                    "databaseId,event,conclusion,startedAt,updatedAt"]))
            except (subprocess.CalledProcessError, OSError, ValueError) as error:
                # A failed gh, a missing gh, or an answer of any other shape: all may pass, and
                # none of them is evidence that there were no runs.
                notes.append(f"{repo}: could not list runs: {why(error)}")
                retry = True
                continue
            if not runs:
                notes.append(f"{repo}: no mutation runs since {SINCE}")
            for run in sorted(runs, key=lambda r: r["startedAt"] or r["updatedAt"]):
                found, note, again = night(gh, repo, run, Path(scratch))
                retry = retry or again
                if found:
                    rows.append(found)
                else:
                    notes.append(note)
    widths = [max([len(c), *(len(r[i]) for r in rows)]) for i, c in enumerate(COLUMNS)]
    out = [f"Mutation pilot, {SINCE} onwards: one row per nightly run", ""]
    out += ["  ".join(cell.ljust(w) for cell, w in zip(r, widths, strict=True)).rstrip()
            for r in [list(COLUMNS), *rows]]
    behavioural = sum(int(r[6]) for r in rows)
    strings = sum(int(r[7]) for r in rows)
    out += ["", f"Totals: behavioural survivors {behavioural}, string-only survivors {strings}"]
    if notes:
        out += ["", "Without a usable report:", *(f"  {n}" for n in notes)]
    out += ["", "mutation-survivor ticks:", *(f"  {ledger(tick, root, r)}" for r in REPOS)]
    return "\n".join(out) + "\n", retry


def evaluate(claude: str, text: str) -> str:
    try:
        return sh([claude, "-p", PROMPT, "--tools", "", "--strict-mcp-config"],
                  stdin=text).strip()
    except (subprocess.CalledProcessError, OSError) as error:
        return f"The evaluation failed ({why(error)}), so there is only the table above."


def parse(argv: list[str] | None) -> argparse.Namespace:
    home = Path.home()
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--marker", type=Path,
                        default=home / ".local" / "state" / "mutation-pilot-review.done")
    parser.add_argument("--code-root", type=Path, default=home / "code" / ORG)
    parser.add_argument("--gh", default=None)
    parser.add_argument("--tick", default=None)
    parser.add_argument("--claude", default=None)
    parser.add_argument("--today", default=datetime.date.today().isoformat(),
                        help="the date to judge the schedule by, YYYY-MM-DD")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse(argv)
    if args.marker.exists():
        return 0
    text, retry = table(args.gh or find("gh"), args.tick or find("tick"), args.code_root)
    print(text)
    print("Evaluation")
    print("")
    print(evaluate(args.claude or find("claude"), text))
    if retry and args.today < LAST_DAY:
        print("")
        print(RETRY)
        return 0
    if retry:
        print("")
        print(GIVING_UP)
    args.marker.parent.mkdir(parents=True, exist_ok=True)
    args.marker.touch()
    return 0


if __name__ == "__main__":
    sys.exit(main())
