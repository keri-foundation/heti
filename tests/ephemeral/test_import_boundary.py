"""The ephemeral bundle depends on nothing else in heti, enforced as a code boundary.

``heti.ephemeral`` may import keripy, the stdlib, and its own siblings — but nothing else inside
``heti`` (a future ``heti.anchored``, party/keystore code, …). The dependency runs one way only:
``heti.anchored`` may reuse this bundle, never the reverse (``this.i`` @m4x7rc, @r5w4np, @vyv56d).
This test is structural and forward-looking: it holds the boundary from day one, before any
anchored code exists, so the keystore-free consume posture can never quietly acquire a dependency
on party code.

One narrow allowance (``this.i`` @cohnne): ``heti.errors`` carries the error-code machinery every
bundle needs and nothing else. It is the local stand-in for the shared ``bakobo.errors`` package,
which will be third-party once it exists and will satisfy this boundary without an exception at all.
"""

import ast
import pathlib

_EPHEMERAL_DIR = pathlib.Path(__file__).resolve().parents[2] / "src" / "heti" / "ephemeral"
_ANCHOR = ["heti", "ephemeral"]  # every file in the bundle is in the flat heti.ephemeral package
_ALLOWED = {"heti.errors"}  # bundle-agnostic error machinery; see this module's docstring


def _imported_modules(tree, anchor):
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield alias.name
        elif isinstance(node, ast.ImportFrom):
            if node.level == 0:
                yield node.module
            else:  # relative import — resolve against this file's package
                base = anchor[: len(anchor) - (node.level - 1)]
                yield ".".join(base + ([node.module] if node.module else []))


def test_ephemeral_imports_nothing_else_in_heti():
    offenders = []
    for py in sorted(_EPHEMERAL_DIR.rglob("*.py")):
        tree = ast.parse(py.read_text(encoding="utf-8"))
        for name in _imported_modules(tree, _ANCHOR):
            if name is None or name == "heti.ephemeral" or name.startswith("heti.ephemeral."):
                continue
            if name in _ALLOWED:
                continue
            if name == "heti" or name.startswith("heti."):
                offenders.append(f"{py.name} imports {name}")
    assert offenders == [], f"ephemeral boundary violated: {offenders}"


def test_ephemeral_public_surface_is_importable():
    import heti.ephemeral as ephemeral

    for name in ("EphemeralKey", "sign_request", "verify_request", "EphemeralVerdict", "errors"):
        assert hasattr(ephemeral, name)
