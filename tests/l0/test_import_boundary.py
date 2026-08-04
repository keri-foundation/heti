"""L0 is the bottom of heti, enforced as a code boundary (``this.i`` @m4x7rc, @r5w4np).

``heti.l0`` may import keripy, the stdlib, and its own siblings — but nothing in ``heti`` above
it (a future ``heti.l1``, party/keystore code, …). This test is structural and forward-looking: it
holds the boundary from day one, before any L1 exists, so the keystore-free verify posture can
never quietly acquire a dependency on party code.

One narrow allowance (``this.i`` @cohnne): ``heti.errors`` carries the error-code machinery every
layer needs and nothing else. It is the local stand-in for the shared ``bakobo.errors`` package,
which will be third-party once it exists and will satisfy this boundary without an exception at all.
"""

import ast
import pathlib

_L0_DIR = pathlib.Path(__file__).resolve().parents[2] / "src" / "heti" / "l0"
_ANCHOR = ["heti", "l0"]  # every file under l0/ is in the flat heti.l0 package
_ALLOWED = {"heti.errors"}  # layer-agnostic error machinery; see this module's docstring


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


def test_l0_imports_nothing_in_heti_above_itself():
    offenders = []
    for py in sorted(_L0_DIR.rglob("*.py")):
        tree = ast.parse(py.read_text(encoding="utf-8"))
        for name in _imported_modules(tree, _ANCHOR):
            if name is None or name == "heti.l0" or name.startswith("heti.l0."):
                continue
            if name in _ALLOWED:
                continue
            if name == "heti" or name.startswith("heti."):
                offenders.append(f"{py.name} imports {name}")
    assert offenders == [], f"L0 boundary violated: {offenders}"


def test_l0_public_surface_is_importable():
    import heti.l0 as l0

    for name in ("EphemeralKey", "sign_request", "verify_request", "VerifyResult", "errors"):
        assert hasattr(l0, name)
