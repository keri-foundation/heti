"""Boundaries the anchored bundle has to hold, checked structurally rather than by review.

Two of them, and they protect different things. The consume half must not reach into the produce
half, because keystore-free verification is the consumable form of open-loop verification and a
dependency on party code would foreclose it (`this.i` @r5w4np). And no hio type may cross heti's
public boundary, because that is what keeps the internal driver a two-way door (@y3f6nk).
"""

import ast
import inspect
import pathlib
import pkgutil

import pytest

import heti

_SRC = pathlib.Path(__file__).resolve().parents[2] / "src" / "heti"
_CONSUME = _SRC / "anchored" / "consume"


def _imported(py, anchor):
    """Every module name a file imports, including the ones spelled as a `from` target.

    ``from heti.anchored import produce`` names a MODULE in ``node.names``, not in ``node.module``,
    so yielding only the latter reports ``heti.anchored`` and the breach is invisible — and that
    spelling is exactly the form a breach would take, since it is how the rest of this suite
    imports the produce half. Found by the boundary sweep written for the produce side, which is
    what a second pair of eyes over a structural test is for.
    """
    tree = ast.parse(py.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield alias.name
        elif isinstance(node, ast.ImportFrom):
            if node.level == 0:
                base = node.module
            else:
                stem = anchor[: len(anchor) - (node.level - 1)]
                base = ".".join(stem + ([node.module] if node.module else []))
            yield base
            for alias in node.names:
                yield f"{base}.{alias.name}"


def test_the_consume_half_never_reaches_into_the_produce_half():
    """Enforced from day one, before a produce half exists, so it can never quietly acquire one."""
    offenders = [
        f"{py.name} imports {name}"
        for py in sorted(_CONSUME.rglob("*.py"))
        for name in _imported(py, ["heti", "anchored", "consume"])
        if name and (name == "heti.anchored.produce" or name.startswith("heti.anchored.produce."))
    ]
    assert offenders == [], f"the keystore-free posture was breached: {offenders}"


def test_the_consume_half_holds_no_keystore():
    """The posture in keripy's own terms: nothing here opens a keystore or a habitat."""
    forbidden = {"keri.app.habbing", "keri.app.keeping"}
    offenders = [
        f"{py.name} imports {name}"
        for py in sorted(_CONSUME.rglob("*.py"))
        for name in _imported(py, ["heti", "anchored", "consume"])
        if name in forbidden
    ]
    assert offenders == [], f"consume must stay keystore-free (@r5w4np): {offenders}"


# --- the no-hio-leak test @y3f6nk has been owed since before there was hio to leak ---

def _public_modules():
    for info in pkgutil.walk_packages(heti.__path__, prefix="heti."):
        if ".testing" in info.name:
            continue  # the fixture kit belongs to neither bundle and is not the public surface
        yield info.name


def _annotations_of(obj):
    try:
        signature = inspect.signature(obj)
    except (TypeError, ValueError):
        return
    for parameter in signature.parameters.values():
        yield parameter.annotation
    yield signature.return_annotation


@pytest.mark.parametrize("module_name", sorted(_public_modules()))
def test_no_hio_type_crosses_the_public_boundary(module_name):
    """heti trades bytes, dicts and frozen dataclasses — never a Doer, Doist, tymth or Hab.

    That rule is what keeps the driver swappable: behind the facade heti may run an async-wrapped
    Doist now and hio's Boss/Crew later, or drop hio entirely should keripy grow a native async
    path, with no consumer change (@y3f6nk).
    """
    import importlib

    module = importlib.import_module(module_name)
    leaked = []
    for name in getattr(module, "__all__", []):
        member = getattr(module, name)
        for annotation in _annotations_of(member):
            text = str(annotation)
            if "hio" in text or "Hab" in text or "Doer" in text or "Doist" in text:
                leaked.append(f"{module_name}.{name}: {text}")
    assert leaked == [], f"hio leaked into the public surface: {leaked}"


def test_the_public_surface_is_actually_importable_without_hio_types():
    from heti.anchored import consume

    for name in consume.__all__:
        assert hasattr(consume, name)
