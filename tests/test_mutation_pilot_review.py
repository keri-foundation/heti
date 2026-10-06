"""tools/mutation/pilot_review.py: the one-shot email that evaluates the mutation pilot.

gh, tick and claude are replaced in process by a fake that answers from a table and records what
it was asked, so nothing here reaches GitHub, reads a real ledger or runs a model.
"""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

TOOLS = Path(__file__).resolve().parent.parent / "tools" / "mutation"


def load():
    spec = importlib.util.spec_from_file_location("mutation_pilot_review",
                                                  TOOLS / "pilot_review.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


review = load()


def report(**overrides):
    data = {
        "commit": "c0ffee", "failure": None, "complete": True,
        "modules": ["src/heti/a.py", "src/heti/b.py"],
        "counts": {"killed": 30, "survived": 5, "no tests": 1},
        "classes": {"behavioural": 2, "string-only": 3},
        "survivors": [],
    }
    data.update(overrides)
    return data


RUNS = {
    "bakobo/heti": [
        {"databaseId": 11, "event": "schedule", "conclusion": "success",
         "startedAt": "2026-10-07T07:17:00Z", "updatedAt": "2026-10-07T09:47:30Z"},
        {"databaseId": 12, "event": "workflow_dispatch", "conclusion": "success",
         "startedAt": "2026-10-08T07:17:00Z", "updatedAt": "2026-10-08T12:20:00Z"},
        {"databaseId": 13, "event": "schedule", "conclusion": "failure",
         "startedAt": "2026-10-09T07:17:00Z", "updatedAt": "2026-10-09T07:30:00Z"},
        {"databaseId": 14, "event": "schedule", "conclusion": "cancelled",
         "startedAt": None, "updatedAt": "2026-10-10T07:30:00Z"},
    ],
    "bakobo/utina": [
        {"databaseId": 21, "event": "schedule", "conclusion": "success",
         "startedAt": "2026-10-07T07:17:00Z", "updatedAt": "2026-10-07T07:40:00Z"},
    ],
}

REPORTS = {
    "11": report(),
    "12": report(complete=False),
    "13": report(failure="mutmut exited 1", counts={}, classes={}),
    # A report written before survivors carried a class: classify them from the diff.
    "21": {key: value for key, value in report(
        modules=[], counts={"killed": 3, "survived": 2},
        survivors=[
            {"mutation": {"removed": ['print("a")'], "added": ['print("A")']},
             "message_sink": "print"},
            {"mutation": {"removed": ["x = 1"], "added": ["x = 2"]}},
        ]).items() if key != "classes"},
}

TICKS = {
    "heti": "2abc  debt   mutation survivor [m:aaaaaaaaaaaa] a.py:1 in f\n"
            "3def  debt   mutation survivor [m:bbbbbbbbbbbb] a.py:2 in f  (closed)\n"
            "4ghi  debt   mutation survivor [m:cccccccccccc] a.py:3 in f  (closed)\n",
    "utina": "(no ticks)\n",
}


class Fake:
    def __init__(self, *, runs=RUNS, reports=REPORTS, ticks=TICKS, answer="Worth it.",
                 fail=()):
        self.runs, self.reports, self.ticks = runs, reports, ticks
        self.answer, self.fail = answer, set(fail)
        self.calls: list[tuple[list[str], str | None, str | None]] = []

    def __call__(self, argv, stdin=None, cwd=None):
        self.calls.append((argv, stdin, cwd))
        tool = Path(argv[0]).name
        if tool in self.fail:
            raise subprocess.CalledProcessError(1, argv, stderr=f"{tool} broke")
        if tool == "gh" and argv[2] == "list":
            repo = argv[argv.index("--repo") + 1]
            if repo not in self.runs:
                raise subprocess.CalledProcessError(1, argv, stderr="HTTP 404")
            return json.dumps(self.runs[repo])
        if tool == "gh":
            run_id = argv[3]
            if run_id not in self.reports:
                raise subprocess.CalledProcessError(1, argv, stderr="no artifact")
            into = Path(argv[argv.index("--dir") + 1])
            into.mkdir(parents=True, exist_ok=True)
            content = self.reports[run_id]
            if content is not None:  # None: an artifact that holds no report at all
                text = content if isinstance(content, str) else json.dumps(content)
                (into / "mutation-report.json").write_text(text)
            return ""
        if tool == "tick":
            name = Path(cwd).name
            if name not in self.ticks:
                raise subprocess.CalledProcessError(1, argv, stderr="not initialized")
            return self.ticks[name]
        return self.answer


def main(tmp_path, monkeypatch, fake, *extra, today="2026-10-19"):
    monkeypatch.setattr(review, "sh", fake)
    marker = tmp_path / "state" / "done"
    code = review.main(["--marker", str(marker), "--code-root", str(tmp_path / "code"),
                        "--gh", "gh", "--tick", "tick", "--claude", "claude",
                        "--today", today, *extra])
    return code, marker


def test_the_review_prints_the_table_then_the_evaluation(tmp_path, monkeypatch, capsys):
    fake = Fake()
    code, marker = main(tmp_path, monkeypatch, fake)
    out = capsys.readouterr().out
    assert code == 0 and marker.exists()
    table, _, evaluation = out.partition("Evaluation")
    assert evaluation.strip().endswith("Worth it.")
    rows = [line.split() for line in table.splitlines()]
    assert ["heti", "2026-10-07", "schedule", "2", "36", "30", "2", "3", "150", "no"] in rows
    assert ["heti", "2026-10-08", "workflow_dispatch", "2", "36", "30", "2", "3", "303",
            "yes"] in rows
    assert ["utina", "2026-10-07", "schedule", "0", "5", "3", "1", "1", "23", "no"] in rows
    assert "heti 2026-10-09 run 13 (failure): the run itself failed: mutmut exited 1" in table
    assert "heti 2026-10-10 run 14 (cancelled): no report: no artifact" in table
    assert "heti: 1 open, 2 closed" in table and "utina: 0 open, 0 closed" in table
    assert "behavioural survivors 5, string-only survivors 7" in table


def test_claude_gets_the_table_on_stdin_and_no_tools(tmp_path, monkeypatch, capsys):
    fake = Fake()
    main(tmp_path, monkeypatch, fake)
    out = capsys.readouterr().out
    (argv, stdin, _), = [c for c in fake.calls if c[0][0] == "claude"]
    assert argv == ["claude", "-p", review.PROMPT, "--tools", "", "--strict-mcp-config"]
    assert not any("dangerously" in a or "permission" in a for a in argv)
    assert stdin == out.partition("Evaluation")[0].rstrip() + "\n"


def test_the_gh_and_tick_calls(tmp_path, monkeypatch):
    fake = Fake()
    main(tmp_path, monkeypatch, fake)
    lists = [c[0] for c in fake.calls if c[0][:3] == ["gh", "run", "list"]]
    assert lists[0] == ["gh", "run", "list", "--repo", "bakobo/heti", "--workflow",
                        "mutation.yml", "--created", ">=2026-10-06", "--limit", "200",
                        "--json", "databaseId,event,conclusion,startedAt,updatedAt"]
    downloads = [c[0] for c in fake.calls if c[0][:3] == ["gh", "run", "download"]]
    assert downloads[0][:7] == ["gh", "run", "download", "11", "--repo", "bakobo/heti",
                                "--name"]
    ticks = [c for c in fake.calls if c[0][0] == "tick"]
    assert [c[0] for c in ticks] == [["tick", "ls", "--all", "--tag", "mutation-survivor"]] * 2
    assert [c[2] for c in ticks] == [str(tmp_path / "code" / r) for r in ("heti", "utina")]


def test_a_failed_evaluation_still_prints_the_table(tmp_path, monkeypatch, capsys):
    code, marker = main(tmp_path, monkeypatch, Fake(fail={"claude"}))
    out = capsys.readouterr().out
    assert code == 0 and marker.exists()
    assert "heti: 1 open, 2 closed" in out
    assert "The evaluation failed (claude broke), so there is only the table above." in out


def test_a_missing_claude_still_prints_the_table(tmp_path, monkeypatch, capsys):
    def fake(argv, stdin=None, cwd=None):
        if argv[0] == "claude":
            raise FileNotFoundError(2, "No such file", "claude")
        return Fake()(argv, stdin, cwd)

    main(tmp_path, monkeypatch, fake)
    assert "The evaluation failed (No such file" in capsys.readouterr().out


def test_unreachable_runs_and_ledgers_are_reported_not_fatal(tmp_path, monkeypatch, capsys):
    fake = Fake(runs={"bakobo/heti": []}, ticks={})
    code, marker = main(tmp_path, monkeypatch, fake)
    out = capsys.readouterr().out
    assert code == 0 and not marker.exists()
    assert "heti: no mutation runs since 2026-10-06" in out
    assert "utina: could not list runs: HTTP 404" in out
    assert "heti: ledger unreadable (not initialized)" in out
    assert "behavioural survivors 0, string-only survivors 0" in out


def test_an_existing_marker_means_silence(tmp_path, monkeypatch, capsys):
    (tmp_path / "state").mkdir()
    (tmp_path / "state" / "done").touch()
    fake = Fake()
    assert main(tmp_path, monkeypatch, fake)[0] == 0
    assert fake.calls == [] and capsys.readouterr().out == ""


def test_sh_runs_a_real_command(tmp_path):
    assert review.sh(["cat"], stdin="hello\n") == "hello\n"
    assert review.sh(["pwd"], cwd=str(tmp_path)).strip() == str(tmp_path)
    with pytest.raises(subprocess.CalledProcessError):
        review.sh(["false"])


def test_find_looks_in_local_bin_too(tmp_path, monkeypatch):
    bin_dir = tmp_path / ".local" / "bin"
    bin_dir.mkdir(parents=True)
    tool = bin_dir / "sometool"
    tool.write_text("#!/bin/sh\n")
    tool.chmod(0o755)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("PATH", "/nonexistent")
    assert review.find("sometool") == str(tool)
    assert review.find("no-such-tool-anywhere") == "no-such-tool-anywhere"


def test_the_defaults(monkeypatch):
    monkeypatch.setenv("HOME", "/home/someone")
    args = review.parse([])
    assert args.marker == Path("/home/someone/.local/state/mutation-pilot-review.done")
    assert args.code_root == Path("/home/someone/code/bakobo")


def test_the_executable_is_the_module():
    wrapper = TOOLS / "pilot-review"
    assert wrapper.is_symlink() and wrapper.resolve() == (TOOLS / "pilot_review.py").resolve()
    assert os.access(wrapper, os.X_OK)


def test_entry_point(tmp_path, monkeypatch):
    import runpy

    (tmp_path / "done").touch()
    monkeypatch.setattr(sys, "argv", ["pilot-review", "--marker", str(tmp_path / "done")])
    with pytest.raises(SystemExit) as exit_:
        runpy.run_path(str(TOOLS / "pilot_review.py"), run_name="__main__")
    assert exit_.value.code == 0


def test_a_clean_fortnight_has_no_notes_section(tmp_path, monkeypatch, capsys):
    fake = Fake(runs={"bakobo/heti": RUNS["bakobo/heti"][:1],
                      "bakobo/utina": RUNS["bakobo/utina"]})
    main(tmp_path, monkeypatch, fake)
    out = capsys.readouterr().out
    assert "Without a usable report" not in out
    assert "behavioural survivors 3, string-only survivors 4" in out


def test_the_cron_fragment_schedules_it_once():
    fragment = (TOOLS.parent.parent / "cron" / "mutation-pilot-review.cron").read_text()
    lines = fragment.splitlines()
    assert lines[:3] == ["# cron-name: heti mutation pilot review (one-shot)",
                         "# cron-boxes: [host]",
                         "# cron-mailto: maintainers@example.org"]
    jobs = [line for line in lines if line and not line.startswith("#")]
    assert jobs == [
        "0 15 19-25 10 * ../heti/tools/mutation/pilot-review"]
    assert "mutation-pilot-review.done" in fragment and "Delete this fragment" in fragment


# --- an incomplete review is retried, not marked done (heti#33 hostile 3) --------------------


def test_a_repo_whose_runs_cannot_be_listed_leaves_the_review_to_retry(
        tmp_path, monkeypatch, capsys):
    fake = Fake(runs={"bakobo/heti": RUNS["bakobo/heti"][:1]})
    code, marker = main(tmp_path, monkeypatch, fake)
    out = capsys.readouterr().out
    assert code == 0 and not marker.exists()
    assert "utina: could not list runs: HTTP 404" in out
    assert out.rstrip().endswith(review.RETRY)
    # claude still evaluates what there is.
    assert any(c[0][0] == "claude" for c in fake.calls)


def test_a_successful_run_whose_artifact_will_not_download_leaves_it_to_retry(
        tmp_path, monkeypatch, capsys):
    runs = {"bakobo/heti": [{**RUNS["bakobo/heti"][0], "databaseId": 99}],
            "bakobo/utina": RUNS["bakobo/utina"]}
    code, marker = main(tmp_path, monkeypatch, Fake(runs=runs))
    out = capsys.readouterr().out
    assert not marker.exists()
    assert "heti 2026-10-07 run 99 (success): no report: no artifact" in out
    assert review.RETRY in out


def test_a_failed_run_without_an_artifact_is_final(tmp_path, monkeypatch, capsys):
    # Run 14 was cancelled and uploaded nothing; that will not change by tomorrow.
    code, marker = main(tmp_path, monkeypatch, Fake())
    assert marker.exists() and review.RETRY not in capsys.readouterr().out


def test_the_last_scheduled_day_marks_it_done_regardless(tmp_path, monkeypatch, capsys):
    fake = Fake(runs={"bakobo/heti": RUNS["bakobo/heti"][:1]})
    code, marker = main(tmp_path, monkeypatch, fake, today=review.LAST_DAY)
    out = capsys.readouterr().out
    assert marker.exists() and review.RETRY not in out
    assert review.GIVING_UP in out


def test_today_defaults_to_the_date(monkeypatch):
    assert review.parse([]).today == review.datetime.date.today().isoformat()


# --- a missing or malformed artifact is a note for that night (heti#33 hostile 5) -------------


@pytest.mark.parametrize("content, why", [
    (None, "the artifact holds no mutation-report.json"),
    ("{not json", "the report is not JSON"),
    ({"modules": [], "counts": "lots", "complete": True, "survivors": []},
     "the report is malformed"),
    ({"modules": [], "counts": {"killed": "3"}, "complete": True, "survivors": []},
     "the report is malformed"),
    (["a", "list"], "the report is malformed"),
    ({"modules": [], "counts": {}, "complete": True, "survivors": [{"mutation": None}]},
     "the report is malformed"),
])
def test_a_bad_artifact_is_noted_and_the_review_goes_on(tmp_path, monkeypatch, capsys,
                                                        content, why):
    reports = {**REPORTS, "21": content}
    code, marker = main(tmp_path, monkeypatch, Fake(reports=reports))
    out = capsys.readouterr().out
    assert code == 0 and marker.exists()
    assert f"utina 2026-10-07 run 21 (success): {why}" in out
    assert ["heti", "2026-10-07", "schedule", "2", "36", "30", "2", "3", "150", "no"] in [
        line.split() for line in out.splitlines()]


# --- gh that cannot be run, or answers nonsense (heti 4190318685) -----------------------------


@pytest.mark.parametrize("failure, why", [
    (FileNotFoundError(2, "No such file or directory", "gh"), "No such file or directory: gh"),
    ("not json", "JSONDecodeError"),
])
def test_an_unreadable_run_list_is_noted_and_retried(tmp_path, monkeypatch, capsys,
                                                    failure, why):
    fake = Fake()

    def flaky(argv, stdin=None, cwd=None):
        if argv[:3] == ["gh", "run", "list"] and "bakobo/utina" in argv:
            if isinstance(failure, Exception):
                raise failure
            return failure
        return fake(argv, stdin, cwd)

    code, marker = main(tmp_path, monkeypatch, flaky)
    out = capsys.readouterr().out
    assert code == 0 and not marker.exists()
    assert "utina: could not list runs: " in out and why in out
    assert review.RETRY in out
    assert ["heti", "2026-10-07", "schedule", "2", "36", "30", "2", "3", "150", "no"] in [
        line.split() for line in out.splitlines()]


def test_gh_missing_for_a_download_is_retried(tmp_path, monkeypatch, capsys):
    fake = Fake()

    def flaky(argv, stdin=None, cwd=None):
        if argv[:3] == ["gh", "run", "download"]:
            raise FileNotFoundError(2, "No such file or directory", "gh")
        return fake(argv, stdin, cwd)

    code, marker = main(tmp_path, monkeypatch, flaky)
    out = capsys.readouterr().out
    assert not marker.exists() and "no report: No such file or directory: gh" in out


# --- artifacts are bounded before they are read (heti 4190318524) -----------------------------


def test_an_oversized_artifact_is_noted_unread(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(review.shared, "MAX_REPORT_BYTES", 64)
    code, marker = main(tmp_path, monkeypatch, Fake())
    out = capsys.readouterr().out
    assert "heti 2026-10-07 run 11 (success): the report is larger than 64 bytes" in out


# --- a run list of the wrong shape is retried, never final (heti#33 fix-pass 1) --------------


@pytest.mark.parametrize("answer", [
    "{}",
    '"runs"',
    "[1]",
    '[{"databaseId": "11", "event": "schedule", "conclusion": "success",'
    ' "startedAt": null, "updatedAt": "2026-10-07T07:17:00Z"}]',
    '[{"databaseId": 11, "event": "schedule", "conclusion": "success", "startedAt": null}]',
])
def test_a_misshapen_run_list_is_retried(tmp_path, monkeypatch, capsys, answer):
    fake = Fake()

    def odd(argv, stdin=None, cwd=None):
        if argv[:3] == ["gh", "run", "list"] and "bakobo/utina" in argv:
            return answer
        return fake(argv, stdin, cwd)

    code, marker = main(tmp_path, monkeypatch, odd)
    out = capsys.readouterr().out
    assert code == 0 and not marker.exists()
    assert "utina: could not list runs: " in out and review.RETRY in out
