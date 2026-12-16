"""U9: display is downstream of evidence, never upstream.

Nothing under ``heti.anchored`` or ``heti.ephemeral`` may import anything under
``heti.tui`` — or the TUI's third-party dependencies — enforced by AST inspection, the
same pattern ``tests/test_coia.py`` uses for the alias layer (docs/history/tui-design.md §2).

The pill's own two boundaries are enforced here for the same reason: entviz is reached
from exactly one module, so the day that package renames its import the change costs one
line, and it is reached only inside a function, so ``heti --help`` from a base install
never pulls a third-party package it does not have.
"""

import ast
import pathlib

import heti

FORBIDDEN = ("heti.tui", "prompt_toolkit", "rich", "entviz")


def _imports(tree: ast.AST):
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            yield from (alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            yield node.module


def test_evidence_modules_never_import_the_display_layer():
    package = pathlib.Path(heti.__file__).parent
    for half in ("anchored", "ephemeral"):
        for source in (package / half).rglob("*.py"):
            tree = ast.parse(source.read_text(), filename=str(source))
            for imported in _imports(tree):
                assert not any(
                    imported == name or imported.startswith(name + ".")
                    for name in FORBIDDEN
                ), f"{source} imports {imported}"


def _reaches_entviz(tree: ast.AST) -> bool:
    """Whether a module names the entviz package as something to import.

    Both spellings count: an ``import`` statement, and the module path handed to
    ``importlib`` — which is how the pill reaches it, so a test that only read import
    statements would pass while the rule was being broken. Prose that mentions entviz is
    not a reach; a string that *is* the module path is.
    """
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            if node.value == "entviz" or node.value.startswith("entviz."):
                return True
    return any(name == "entviz" or name.startswith("entviz.") for name in _imports(tree))


def test_the_pill_is_the_only_module_that_reaches_entviz():
    package = pathlib.Path(heti.__file__).parent
    named = sorted(
        source.name for source in (package / "tui").rglob("*.py")
        if _reaches_entviz(ast.parse(source.read_text(), filename=str(source)))
    )
    assert named == ["pill.py"], "the swap is one import, in one place"


def test_nothing_in_the_tui_imports_entviz_at_module_scope():
    """The console script imports ``heti.tui.commands`` to answer ``--help``, and a base
    install has no entviz at all, so the import has to happen inside a function.

    Only the statements that actually run are inspected: a ``TYPE_CHECKING`` block is a
    note to a type checker and executes never, which is the whole point of it.
    """
    package = pathlib.Path(heti.__file__).parent
    for source in (package / "tui").rglob("*.py"):
        tree = ast.parse(source.read_text(), filename=str(source))
        for node in tree.body:
            if not isinstance(node, (ast.Import, ast.ImportFrom)):
                continue
            for imported in _imports(node):
                assert not imported.startswith("entviz"), f"{source} imports {imported}"
