"""Smoke test: confirms the package imports, and that the suite counts what it appears to."""

import ast
import collections
import pathlib

import heti


def test_version_is_a_nonempty_string():
    assert isinstance(heti.__version__, str)
    assert heti.__version__


def test_no_test_module_defines_the_same_name_twice():
    """A shadowed test is dead weight nothing else can report.

    Python rebinds the name in silence, so the earlier body never runs; the file still reports
    fully covered, because the surviving definition executes; and a reader counts one more test
    than the suite does. The last one cost about eighty lines of `test_network_commands.py`,
    where a copy-paste wore the next test's name, and it was found by eye rather than by anything
    that would have found it again.
    """
    tests = pathlib.Path(__file__).parent
    shadowed = {}
    for path in sorted(tests.rglob("test_*.py")):
        defined = [node.name for node in ast.parse(path.read_text()).body
                   if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))]
        twice = sorted(name for name, count in collections.Counter(defined).items() if count > 1)
        if twice:
            shadowed[str(path.relative_to(tests))] = twice

    assert shadowed == {}, (
        f"these definitions are shadowed by a later one of the same name and never run: "
        f"{shadowed}"
    )
