"""The configuration quarantine: heti the library never learns that a standing set exists.

`this.i` @0wrjurj0 rules that **heti has no default witness posture** — the caller states the
witness set and the threshold per AID, and heti does not choose — while saying in the same
breath what the exception is: "Applications may and should default; heti is not the layer that
knows a deployment's witnesses." @7trt3us8 builds that default, and puts it in the session/TUI
layer, "and ``heti.anchored.produce`` keeps @0wrjurj0's posture exactly as written".

So there is a line, and this file is where it is enforced rather than remembered. The
evidence-producing and evidence-consuming planes — everything under ``heti.anchored`` and
``heti.ephemeral`` — may not:

* **import** :mod:`heti.tui.config`, or anything else under ``heti.tui``;
* **parse** the file, which in practice means reaching for a TOML reader at all;
* **name** the file, which is how a plane would find one without importing anything.

The archive is the one place the library touches these bytes, and what it does with them is
the whole of what it is allowed to do: ``archive._tree`` walks every file under the home and
copies it verbatim, so a lockbox's own copy travels into a backup without anything in
``produce`` knowing what it is. That is carrying an opaque file, not defaulting from one.

The technique is ``tests/test_coia.py``'s, which guards the alias quarantine the same way, and
utina's ``tests/test_purity.py`` before it: the AST rather than the runtime import graph,
because a lazy import inside a function body is exactly the shape a breach would take.
"""

from __future__ import annotations

import ast
import pathlib

import pytest

SRC = pathlib.Path(__file__).resolve().parent.parent / "src" / "heti"

#: The planes that must not learn about the application's configuration.
QUARANTINED = ("anchored", "ephemeral")

#: The layer the standing witness set lives in, which those planes may not reach for.
SESSION_LAYER = "heti.tui"

#: The library-level reader of the same file (`this.i` @5lz940sh). A caller may ask it for the
#: standing set; a plane may not, because a plane that read it would be defaulting from it, and
#: @5lz940sh holds @0wrjurj0's posture exactly by keeping it out of ``heti.anchored.produce``.
LIBRARY_READER = "heti.config"

#: Every module name that reads TOML. A plane that imported one of these would be parsing the
#: config whether or not it imported heti's own reader, so the ban is on the capability rather
#: than on the module that wraps it.
TOML_READERS = ("tomllib", "tomli", "toml", "tomlkit")


def quarantined_modules() -> list[pathlib.Path]:
    """Every source file the quarantine covers, so a new module needs no edit here."""
    return [path for plane in QUARANTINED for path in sorted((SRC / plane).rglob("*.py"))]


def package_of(path: pathlib.Path) -> str:
    """The dotted package a source file lives in, so relative imports resolve.

    ``heti/anchored/produce/archive.py`` and ``heti/anchored/produce/__init__.py`` both answer
    ``heti.anchored.produce``, which is the same answer for the same reason: dropping the last
    component drops the module's own name in the first case and ``__init__`` in the second.
    """
    parts = list(path.relative_to(SRC.parent).with_suffix("").parts)
    parts.pop()
    return ".".join(parts)


def imported_modules(tree: ast.AST, package: str) -> set[str]:
    """Every module a parsed source file names, with relative imports resolved.

    Absolute dotted names rather than roots, because one forbidden name here is *inside* heti:
    a root would answer ``heti`` for every import in the package and catch nothing. Each
    ``from X import y`` contributes both ``X`` and ``X.y``, because ``from heti.tui import
    config`` names the module in the second position and is the shortest way past a check that
    reads only the first.
    """
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                names.add(alias.name)
        elif isinstance(node, ast.ImportFrom):
            base = package
            if node.level == 0:
                base = ""
            elif node.level > 1:
                # level 1 is the module's own package; each level above it climbs one.
                bits = package.split(".")
                base = ".".join(bits[: len(bits) - (node.level - 1)])
            full = f"{base}.{node.module}" if base and node.module else (node.module or base)
            names.add(full)
            for alias in node.names:
                names.add(f"{full}.{alias.name}")
    return names


def offenders_in(source: str, filename: str, package: str) -> set[str]:
    """The forbidden modules ``source`` imports: the session layer, the library-level reader of
    the same file, and any TOML reader."""
    named = imported_modules(ast.parse(source, filename=filename), package)
    return {
        name
        for name in named
        if any(name == layer or name.startswith(layer + ".")
               for layer in (SESSION_LAYER, LIBRARY_READER))
        or name.partition(".")[0] in TOML_READERS
    }


def test_every_quarantined_plane_has_modules() -> None:
    """A vacuous quarantine would pass forever after a bad refactor."""
    found = {path.relative_to(SRC).parts[0] for path in quarantined_modules()}
    assert set(QUARANTINED) <= found


@pytest.mark.parametrize(
    "path",
    [path for plane in QUARANTINED for path in sorted((SRC / plane).rglob("*.py"))],
    ids=lambda p: str(p.relative_to(SRC)),
)
def test_an_evidence_plane_neither_reads_the_configuration_nor_reaches_for_the_layer_that_does(
    path: pathlib.Path,
) -> None:
    found = offenders_in(path.read_text(encoding="utf-8"), str(path), package_of(path))
    assert not found, (
        f"{path.relative_to(SRC.parent)} imports {sorted(found)}. heti the library has no "
        "default witness posture and never chooses a witness set (`this.i` @0wrjurj0); the "
        "standing set is the application's, and it lives in the session/TUI layer "
        "(@7trt3us8). This plane may CARRY a lockbox's own copy into an archive as opaque "
        "bytes, which is what `archive._tree` already does for every file under the home — "
        "it may not parse it, default from it, or reach for the layer that does. Pass the "
        "value in from the composition root instead."
    )


@pytest.mark.parametrize(
    "path",
    [path for plane in QUARANTINED for path in sorted((SRC / plane).rglob("*.py"))],
    ids=lambda p: str(p.relative_to(SRC)),
)
def test_an_evidence_plane_does_not_even_know_what_the_file_is_called(
    path: pathlib.Path,
) -> None:
    """The import ban with its back door shut.

    A plane that never imported anything could still reach a lockbox's copy by name —
    ``open(os.path.join(home, "config.toml"))`` imports nothing that any check above would
    see. So the file name itself is quarantined, which is also the honest statement of the
    rule: the library does not know this file exists.
    """
    from heti.tui import config

    source = path.read_text(encoding="utf-8")
    assert config.FILE not in source, (
        f"{path.relative_to(SRC.parent)} names {config.FILE!r}. The library carries a "
        "lockbox's configuration into an archive as one more file under the home and knows "
        "nothing else about it (@7trt3us8); naming it is how it would come to know more."
    )


def test_the_guard_catches_every_shape_of_the_import_it_forbids() -> None:
    """The guard's own teeth, since a guard that cannot fail guards nothing."""
    for source in (
        "import heti.tui.config\n",
        "from heti.tui.config import read\n",
        "from heti.tui import config\n",
        "def mint():\n    from heti.tui.config import read\n    return read\n",
        "import tomllib\n",
        "from tomllib import loads\n",
        "def mint():\n    import tomllib\n    return tomllib\n",
        "from ...tui.config import read\n",
        "import heti.config\n",
        "from heti.config import load\n",
        "from heti import config\n",
        "def mint():\n    from heti.config import load\n    return load\n",
        "from ...config import load\n",
        "from ... import config\n",
    ):
        assert offenders_in(source, "anchored/produce/facets.py", "heti.anchored.produce"), source
    # And does not fire on the imports these planes legitimately make.
    for innocent in (
        "from heti.errors import BakoboError\n",
        "from . import errors\n",
        "from .facets import OwnFacet\n",
        "import json\n",
        "import pyzipper\n",
        "from heti.configuration_of_something_else import x\n",
    ):
        assert not offenders_in(
            innocent, "anchored/produce/archive.py", "heti.anchored.produce"
        ), innocent


def test_package_of_answers_the_same_for_a_module_and_its_package_init() -> None:
    assert package_of(SRC / "anchored" / "produce" / "archive.py") == "heti.anchored.produce"
    assert package_of(SRC / "anchored" / "produce" / "__init__.py") == "heti.anchored.produce"


#: The one thing the reader may reach for across the boundary. Codes classify by meaning and
#: never by origin (``heti/tui/errors.py``), so where this surface meets an obstacle the library
#: already named — a path the operating system refuses — it raises the identical code by
#: importing it, exactly as ``heti/tui/commands.py`` does.
SHARED_ERRORS = "heti.anchored.produce.errors"


@pytest.mark.parametrize(("relative", "package"), [
    (("tui", "config.py"), "heti.tui"),
    # The reader itself, since @5lz940sh moved it to library level.
    (("config.py",), "heti"),
])
def test_the_session_layers_own_reader_holds_no_lockbox(relative, package) -> None:
    """The quarantine's other side, which is a smaller claim and still worth pinning.

    The forbidden direction is a plane reaching *up*; a surface reaching down into the library
    is what a surface is for, and ``heti/tui/commands.py`` does it on every line. What would be
    wrong here is narrower: a reader that opened a lockbox, or asked one anything, would make
    the standing set a thing the library participates in rather than a file somebody hands it a
    path to. So it may name the shared error registry and nothing else.
    """
    module = SRC.joinpath(*relative)
    named = imported_modules(
        ast.parse(module.read_text(encoding="utf-8"), filename=str(module)), package
    )
    reached = {
        name
        for name in named
        if name.startswith(("heti.anchored", "heti.ephemeral"))
        and not name.startswith(SHARED_ERRORS)
        and name != "heti.anchored.produce"
    }
    assert not reached, (
        f"{module.relative_to(SRC.parent)} imports {sorted(reached)}. It reads a file and reports what "
        "is in it; the lockbox is handed to it as a path by whoever has one."
    )
