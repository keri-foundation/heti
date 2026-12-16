"""The heti TUI: a flow-mode REPL over the heti library (docs/history/tui-design.md).

This package is display and dispatch only — evidence never flows upward from it, so nothing
under ``heti.anchored`` or ``heti.ephemeral`` may import anything here (the quarantine
``tests/tui/test_quarantine.py`` enforces by AST inspection). Its third-party dependencies —
``prompt_toolkit`` and ``rich`` — arrive only through the ``heti[tui]`` extra, and only
``heti.tui.repl`` imports them, so ``heti --help`` and the failure path both work from a
base install.
"""
