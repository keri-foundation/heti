"""Isolation and boundaries for the produce half (plan group `X`).

These are the tests that fail when somebody adds the wrong thing later, rather than the tests that
describe what heti does today. Four properties are under guard here.

The consume half must never reach the produce half, because keystore-free verification is the
consumable form of open-loop verification and a dependency on party code would foreclose it
(`this.i` @r5w4np). `tests/anchored/test_import_boundary.py` already checks the direct import, so
what is added here is the part that was still owed: the boundary held **transitively**, over the
whole import graph reachable from the consume package, and confirmed at runtime in a fresh
interpreter rather than only in the source text.

No keripy or hio type may cross the public boundary, because that is what keeps the internal driver
a two-way door (@y3f6nk). Annotations are checked, and so are the values that actually come back
from a live lockbox — an annotation is a claim about a return, and this repo cares about what
crosses.

A facet is one face a party presents, and the isolation between two of them is the whole reason to
have two (@3v6pr7st). Rows X3 and X4 test a property **no cryptographic check can catch**: if a
facet's exported KEL names a sibling, or if any call hands out a list of a party's facets, the two
faces are linked forever — and every signature in the leaked material verifies perfectly, so
nothing downstream can notice. Correlation is not a validity failure; it is a disclosure that
passes validation.

The surface conventions the anchored bundle inherits from `heti.ephemeral` — keyword-only
everywhere, and plain data crossing the boundary (`docs/history/anchored-api.md` §1, @9ezdh7cn) — are
enforced structurally in X8 and X9 rather than left to review.

Row X6 (`heti.ephemeral` imports nothing inside heti but `heti.errors`) is **not** here.
`tests/ephemeral/test_import_boundary.py` already covers it, and a second copy would only add a
place for the two to disagree.
"""

import ast
import dataclasses
import inspect
import pathlib
import re
import subprocess
import sys

import pytest
from keri.core import scheming

from heti.anchored import consume, produce
from heti.anchored.produce import lockbox as lockbox_module
from heti.anchored.produce import fitness
from heti.errors import BakoboError

_SRC = pathlib.Path(__file__).resolve().parents[2] / "src" / "heti"
_PRODUCE_DIR = _SRC / "anchored" / "produce"
_CONSUME_DIR = _SRC / "anchored" / "consume"
_PRODUCE = "heti.anchored.produce"
_TESTING = "heti.testing"

NONE = dict(witnesses=(), toad=0)
"""No witnesses, threshold nil: the one posture that completes with no network at all."""


# --- reading the source: an import walker that also sees ``from package import module`` ---


def _imported(py, anchor):
    """Every module name a file imports, resolved to absolute form.

    Deliberately wider than the walker in `tests/anchored/test_import_boundary.py`: a
    ``from heti.anchored import produce
from heti.errors import BakoboError`` names the *package* in the AST, so a walker that yields
    only ``node.module`` reports ``heti.anchored`` and the breach goes unseen. Each imported alias
    is therefore also offered as a candidate submodule.
    """
    tree = ast.parse(py.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield alias.name
        elif isinstance(node, ast.ImportFrom):
            if node.level == 0:
                module = node.module
            else:
                base = anchor[: len(anchor) - (node.level - 1)]
                module = ".".join(base + ([node.module] if node.module else []))
            if not module:
                continue
            yield module
            for alias in node.names:
                yield f"{module}.{alias.name}"


def _file_for(module_name):
    """The file backing a ``heti.*`` module name, or ``None`` when the name is not heti's."""
    if module_name != "heti" and not module_name.startswith("heti."):
        return None
    where = _SRC.joinpath(*module_name.split(".")[1:])
    if where.with_suffix(".py").is_file():
        return where.with_suffix(".py")
    if (where / "__init__.py").is_file():
        return where / "__init__.py"
    return None


def _anchor_for(py):
    """The package a file sits in, as a name list, so relative imports resolve correctly.

    The last part is always dropped, for a module and for an ``__init__`` alike: the anchor of
    ``produce/pending.py`` is ``heti.anchored.produce``, not ``…produce.pending``. Returning the
    module's own path instead made ``_file_for`` answer ``None`` for every ``from . import x``,
    which silently truncated every walk below at its first relative import — and this half is
    written almost entirely in relative imports, so the sweeps were passing because they stopped
    rather than because the boundary held. A reachability assertion over a graph the walker never
    traversed excludes nothing, which is why the rows below now assert that the walk ARRIVED
    somewhere before asserting what it did not reach.
    """
    parts = py.resolve().relative_to(_SRC.parent).with_suffix("").parts
    return list(parts[:-1])


def _reachable(seeds):
    """Every heti module reachable from ``seeds`` by following imports, with how it was reached."""
    routes = {}
    frontier = [(py, (py.name,)) for py in seeds]
    while frontier:
        py, route = frontier.pop()
        for name in _imported(py, _anchor_for(py)):
            step = route + (name,)
            if name in routes:
                continue
            routes[name] = step
            reached = _file_for(name)
            if reached is not None:
                frontier.append((reached, step))
    return routes


# --- X1: the consume half never reaches the produce half, however many hops it takes ---


def test_nothing_reachable_from_the_consume_half_pulls_in_the_produce_half():
    """X1. The transitive boundary: not one direct import, but the whole graph behind it.

    A direct import is the breach anyone would notice in review. The breach that survives review is
    the third hop — consume imports a shared helper, the helper grows a produce import, and the
    keystore-free posture @r5w4np guarantees is gone with nobody having written the forbidden line
    in a consume file.
    """
    routes = _reachable(sorted(_CONSUME_DIR.rglob("*.py")))

    # Guard on the guard, and it is not decoration. An exclusion asserted over a graph the walker
    # failed to traverse excludes nothing and passes for ever — which is exactly what happened
    # here until 2026-08-18: `_anchor_for` returned each module's own path instead of its package,
    # so `_file_for` answered None at every `from . import x`, and this half is written almost
    # entirely in relative imports. The walk stopped at the first hop and the row went green on a
    # graph one node deep. So prove arrival before asserting absence: consume reaches its own
    # `resolve` module only by following a relative import, and reaching keripy proves the walk
    # left heti at all.
    # `scratch` is reachable ONLY by resolving a relative import correctly, which is what makes it
    # the discriminator: with the old anchor this assertion fails while the offender check below
    # still passes. Note the broken walk reached MORE names, not fewer — it minted unresolvable
    # ones it could not follow — so "the walk looked big" would not have caught it either.
    assert "heti.anchored.consume.scratch" in routes, "the walk never followed a relative import"

    offenders = [
        " -> ".join(route)
        for name, route in sorted(routes.items())
        if name == _PRODUCE or name.startswith(f"{_PRODUCE}.")
    ]
    assert offenders == [], f"the keystore-free posture was breached along: {offenders}"


def test_importing_the_consume_half_in_a_fresh_interpreter_loads_no_produce_module():
    """X1's runtime half, because source text is a claim and ``sys.modules`` is the fact.

    A subprocess is the only honest way to ask it: this process has already imported the produce
    half, so nothing measured in here could distinguish loaded-by-consume from loaded-by-the-suite.
    The keystore modules are checked in the same breath — consume must not open a keystore, and
    that too is a fact about what ran, not about what was written (@r5w4np).
    """
    script = (
        "import sys\n"
        "import heti.anchored.consume\n"
        "print(sorted(m for m in sys.modules if m.startswith('heti.anchored.produce')))\n"
        "print(sorted(m for m in sys.modules if m in "
        "('keri.app.habbing', 'keri.app.keeping')))\n"
    )
    finished = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True)
    assert finished.returncode == 0, finished.stderr
    produce_modules, keystore_modules = finished.stdout.strip().splitlines()
    assert produce_modules == "[]", f"importing consume loaded produce: {produce_modules}"
    assert keystore_modules == "[]", f"importing consume opened a keystore: {keystore_modules}"


# --- the published surface, discovered rather than listed ---


def _produce_modules():
    """Every module in the produce package, found by walking the directory.

    Not a list of names. Modules arrive — witnessing, designation, the OOBI bridge — and a
    hardcoded list is a boundary test that quietly stops covering the thing it exists to cover.
    """
    import importlib

    for py in sorted(_PRODUCE_DIR.rglob("*.py")):
        parts = py.relative_to(_SRC).with_suffix("").parts
        name = "heti." + ".".join(parts[:-1] if parts[-1] == "__init__" else parts)
        yield importlib.import_module(name)


def _published(package_modules, package):
    """What a package promises: the ``__all__`` of the package and of every module in it.

    ``__all__`` is heti's own statement of what it publishes, so it is the honest definition of
    "the public surface" — and it is self-maintaining, since a new published name lands in one of
    these lists or it is not published at all. Names whose objects come from elsewhere (the shared
    error machinery, re-exported codes) are somebody else's surface and are left to their own
    tests.
    """
    found = {}
    for module in package_modules:
        for name in getattr(module, "__all__", []):
            member = getattr(module, name)
            if getattr(member, "__module__", "").startswith(package):
                found.setdefault(f"{name}", member)
    return found


def _public_members(klas):
    """Public members of a class as they are *defined*, so a property is a property.

    Dunders are excluded: Python fixes their calling convention, so ``__exit__`` taking three
    positional arguments is the language's decision and not heti's.
    """
    for name in sorted(dir(klas)):
        if name.startswith("_"):
            continue
        yield name, inspect.getattr_static(klas, name)


def _underlying(member):
    """The function inside a property, classmethod or staticmethod, for signature work."""
    if isinstance(member, property):
        return member.fget
    if isinstance(member, (classmethod, staticmethod)):
        return member.__func__
    return member


def _signature_of(member):
    try:
        return inspect.signature(_underlying(member))
    except (TypeError, ValueError):
        return None


def _needs_no_arguments(member):
    """Whether a bound member can be reached with nothing but the instance."""
    signature = _signature_of(member)
    if signature is None:
        return False
    parameters = list(signature.parameters.values())
    if parameters and parameters[0].name in ("self", "cls"):
        parameters = parameters[1:]
    return all(
        parameter.default is not inspect.Parameter.empty
        or parameter.kind in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD)
        for parameter in parameters
    )


def _returns_nothing(member):
    """Whether a member declares it returns ``None``, and so can disclose nothing by returning."""
    signature = _signature_of(member)
    return signature is not None and str(signature.return_annotation) in ("None", "NoneType")


ONE_WAY_DOORS = frozenset({"abandon"})
"""Published calls the live sweeps must never make, because making them is irreversible.

Kept as a named set rather than an inline check so that adding to it is a visible decision. The
test below pins that every name here really is on the surface, so a verb that gets renamed cannot
leave a silent hole in the sweep.
"""


def test_the_verbs_held_back_from_the_live_sweep_all_still_exist():
    """A guard on the guard: an exclusion that no longer matches anything excludes nothing."""
    surface = {name for _, member in ((produce.OwnFacet, produce.OwnFacet),)
               for name in dir(produce.OwnFacet) if not name.startswith("_")}
    assert ONE_WAY_DOORS <= surface, f"stale exclusions: {ONE_WAY_DOORS - surface}"


async def _crossing_values(box, facets):
    """Everything the published surface hands back when asked for nothing in particular.

    Only the members that need no argument are called, and that is the point rather than a
    limitation: a call that must be *told* which facet it is about cannot enumerate a party's
    facets, so the calls worth sweeping are exactly the ones that need no identifier. Members
    declared to return ``None`` are skipped, since a call that returns nothing discloses nothing —
    which is also what keeps ``close`` out of the sweep.

    A ``TypeError`` is a refusal rather than a fault. ``Lockbox.facet`` has a default for both of
    its parameters and still insists on exactly one of them, so it demands an identifier at runtime
    where its signature could not say so; that refusal is the guard the sweep is looking for. A
    ``BakoboError`` is the same thing said in heti's own vocabulary — ``approval_request`` on a
    facet with no delegator, for instance — and is if anything stronger evidence of a guard, since
    it carries a code a caller can act on. Any *other* failure is a published call that will not
    answer, and is reported.

    ``abandon`` is the one call held back, and it is held back for what it *is* rather than for
    what it returns: rotating to an empty next-key commitment destroys a facet's future
    permanently, with no undo anywhere in the protocol. A sweep that calls everything reachable
    would abandon every facet it was given and then find that ``rotate`` no longer works — which is
    the sweep breaking its own subject, not a finding.
    """
    handled = []
    failed = []
    subjects = [("Lockbox", box)] + [(type(facet).__name__, facet) for facet in facets]
    for owner, instance in subjects:
        for name, member in _public_members(type(instance)):
            if name in ONE_WAY_DOORS or not _needs_no_arguments(member) \
                    or _returns_nothing(member):
                continue
            label = f"{owner}.{name}"
            try:
                value = getattr(instance, name)
                if not isinstance(member, property):
                    value = value()
                    if inspect.isawaitable(value):
                        value = await value
            except (TypeError, BakoboError):
                continue
            except Exception as failure:  # noqa: BLE001 — the failure itself is the finding
                failed.append(f"{label}: {type(failure).__name__}: {failure}")
                continue
            handled.append((label, value))
    assert failed == [], f"the published surface would not answer: {failed}"
    return handled


def _parts_of(label, value):
    """A value and everything reachable inside it, labelled by where it sits."""
    yield label, value
    if isinstance(value, (str, bytes, bytearray)):
        return
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        for field in dataclasses.fields(value):
            yield from _parts_of(f"{label}.{field.name}", getattr(value, field.name))
    elif isinstance(value, (tuple, list, set, frozenset)):
        for index, item in enumerate(value):
            yield from _parts_of(f"{label}[{index}]", item)
    elif isinstance(value, dict):
        for key, item in value.items():
            yield from _parts_of(f"{label}[{key!r}]", item)


@pytest.fixture
async def party(home, passcode, recovery):
    """One lockbox holding three facets, one of which has rotated twice.

    Three rather than two, because a leak that names "the other facet" and a leak that names all of
    them are different bugs, and rotations because history is where a sibling's key material would
    end up if it ended up anywhere.
    """
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        facets = [await box.mint(alias=name, **NONE) for name in ("work", "clinic", "market")]
        await facets[0].rotate()
        await facets[0].rotate()
        await facets[1].rotate()
        yield box, facets


# --- X2: no keripy or hio type on the public surface ---


_FOREIGN = re.compile(
    r"\b(keri|hio|Habery|Hab|Habitat|Keeper|Manager|Doer|Doist|Tymth|Tymist|Siger|Cigar|"
    r"Signer|Salter|Kever|Kevery|Serder|Baser|Filer|Prefixer|Diger|Tholder|Matter|Indexer|"
    r"Counter|Organizer|Parser)\b"
)
"""keripy's and hio's vocabulary, matched whole so a heti name that merely contains one is safe."""


def _annotations_of(member):
    signature = _signature_of(member)
    if signature is None:
        return
    for parameter in signature.parameters.values():
        yield parameter.name, parameter.annotation
    yield "return", signature.return_annotation


def test_no_keripy_or_hio_type_is_named_anywhere_on_the_produce_surface():
    """X2. Every parameter and every return of every published callable, not a sampled few.

    The existing check in `tests/anchored/test_import_boundary.py` looks at the members named in a
    module's ``__all__``; a class named there passes trivially, because a class object's own
    signature says nothing about its methods. This walks into them.
    """
    published = _published(_produce_modules(), _PRODUCE)
    leaked = []
    for name, member in sorted(published.items()):
        members = [(name, member)]
        if inspect.isclass(member):
            members += [(f"{name}.{inner}", found) for inner, found in _public_members(member)]
        for label, found in members:
            for where, annotation in _annotations_of(found):
                if annotation is not inspect.Parameter.empty and _FOREIGN.search(str(annotation)):
                    leaked.append(f"{label}({where}: {annotation})")
    assert leaked == [], f"a keripy or hio type is named on the public surface (@y3f6nk): {leaked}"


async def test_no_keripy_or_hio_object_is_ever_actually_handed_back(party):
    """X2's teeth: what a live lockbox returns, since an annotation is a claim and this is a fact.

    An unannotated return leaks nothing in the source text and everything at runtime, so the values
    are inspected — recursively, because a keripy object inside a tuple or a dataclass field has
    crossed the boundary just as surely as one returned outright.
    """
    box, facets = party
    leaked = []
    for label, value in await _crossing_values(box, facets):
        for where, part in _parts_of(label, value):
            origin = type(part).__module__
            if origin.startswith("keri") or origin.startswith("hio"):
                leaked.append(f"{where} is {origin}.{type(part).__name__}")
    assert leaked == [], f"a keripy or hio object crossed the boundary (@y3f6nk): {leaked}"


# --- X3: a facet's exported KEL names no other facet ---


async def test_an_exported_kel_names_no_other_facet_of_the_same_party(party):
    """X3. The correlation invariant, over three facets and four rotations between them.

    Every AID and every public key belonging to a sibling is looked for in each facet's exported
    KEL, across the whole history rather than the current state, because a key that was rotated
    away is as good a correlation handle as a key in use. The KEL is also checked to contain its
    *own* identifiers, so the test cannot pass by exporting nothing (@3v6pr7st).
    """
    box, facets = party
    marks = {}
    for facet in facets:
        state = facet.key_state
        marks[facet.aid] = {facet.aid, *state.keys, *state.next_keys}

    for facet in facets:
        stream = facet.kel()
        assert facet.aid.encode() in stream, "a KEL that names nobody proves nothing"
        assert any(key.encode() in stream for key in facet.key_state.keys)
        leaked = sorted(
            mark
            for aid, owned in marks.items()
            if aid != facet.aid
            for mark in owned
            if mark.encode() in stream
        )
        assert leaked == [], f"{facet.alias}'s KEL names another facet (@3v6pr7st): {leaked}"


async def test_a_rotated_away_key_never_appears_in_a_siblings_kel(home, passcode, recovery):
    """X3's history arm: the keys a facet has *finished* with are still a correlation handle.

    Rotation retires a key from use and not from the record, so a sibling's KEL that carried one
    would link the two faces for as long as either KEL exists — and would verify cleanly while
    doing it.
    """
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        first = await box.mint(alias="first", **NONE)
        second = await box.mint(alias="second", **NONE)
        retired = set(first.key_state.keys)
        for _ in range(3):
            retired |= set((await first.rotate()).keys)
            await second.rotate()

        stream = second.kel()
        found = sorted(key for key in retired if key.encode() in stream)
        assert found == [], f"a sibling's retired keys are in this KEL (@3v6pr7st): {found}"


# --- X4: no public call enumerates a party's facets except through its own lockbox ---


async def test_no_public_call_enumerates_a_partys_facets(party):
    """X4. The same invariant from the other side, stated over the shape of the API.

    Every published member that can be reached without being told *which* facet is called on a live
    party of three, and the AIDs discoverable in what comes back are counted. Exactly one such call
    may yield more than one: ``Lockbox.facets``, which the owner reaches through their own lockbox
    and nobody else reaches at all. Requiring an identifier is itself the guard, which is why the
    sweep covers precisely the calls that require none.
    """
    box, facets = party
    aids = {facet.aid for facet in facets}
    enumerating = []
    for label, value in await _crossing_values(box, facets):
        found = set()
        for _, part in _parts_of(label, value):
            if isinstance(part, produce.Facet):
                found.add(part.aid)
            elif isinstance(part, (str, bytes)):
                blob = part if isinstance(part, bytes) else part.encode()
                found |= {aid for aid in aids if aid.encode() in blob}
        if len(found) > 1:
            enumerating.append(label)
    assert enumerating == ["Lockbox.facets"], (
        f"a party's facets are enumerable outside their own lockbox (@3v6pr7st): {enumerating}"
    )
    assert not box.closed, "the sweep closed the lockbox, so it swept less than it reports"


def test_the_consume_half_cannot_even_name_a_facet():
    """X4's other side, and the reason it holds: the verifier has no facet vocabulary at all.

    A facet is a produce-half type, and X1 forbids consume importing produce, so the consume
    surface could not return one even by accident. This states that as a property of the source
    rather than as a consequence somebody has to derive.
    """
    named = [
        f"{py.name}:{number}"
        for py in sorted(_CONSUME_DIR.rglob("*.py"))
        for number, line in enumerate(py.read_text(encoding="utf-8").splitlines(), start=1)
        if re.search(r"\bFacet\b", line)
    ]
    assert named == [], f"the consume half is speaking about facets: {named}"

    published = _published([consume], "heti.anchored.consume")
    assert [name for name in published if "facet" in name.lower()] == []


# --- X5: a witness set is designated per facet, and never defaulted into ---


def test_minting_has_no_default_witness_designation():
    """X5. Structural, over the signature: ``witnesses`` has no default and cannot acquire one.

    `test_mint.py` proves the call fails today. This pins the reason it fails, so a default added
    later is caught at the signature rather than by a behavioural test somebody adjusts to match.
    Incepting without witnesses is supported and is a poor posture in every deployment, so a
    library default is precisely the shape in which the weak posture would be adopted silently
    (@0wrjurj0).
    """
    witnesses = inspect.signature(produce.Lockbox.mint).parameters["witnesses"]
    assert witnesses.default is inspect.Parameter.empty
    assert witnesses.kind is inspect.Parameter.KEYWORD_ONLY


def test_heti_holds_no_witness_of_its_own_anywhere_in_the_produce_source():
    """X5's other half: no module-level default witness set for a facet to fall back on.

    Two facets may designate the same witnesses when their owner chooses that, and the choice must
    be the owner's each time — heti is not the layer that knows a deployment's witnesses. A
    hardcoded witness AID or URL in this package would be that choice made once, for everyone, out
    of sight (@0wrjurj0).
    """
    aid = re.compile(r"\b[BDE][A-Za-z0-9_-]{43}\b")
    url = re.compile(r"\b(?:https?|wss?)://")
    fixtures = _SRC.parents[1] / "tests" / "fixtures" / "sedi"
    profile_saids = {
        scheming.Schemer(raw=(fixtures / f"current-{name}.schema.json").read_bytes()).said
        for name in ("guardian", "ward-authz", "county", "age-portrait", "age", "core",
                     "residence")
    }
    # The JSON Schema dialect ACDC 1.0 requires is an identifier spelled as a URL, compared and
    # never fetched (@5ygc8ygm), so it is no more a witness than a profile SAID is.
    dialect = fitness.DIALECT
    found = [
        f"{py.name}:{number}: {line.strip()}"
        for py in sorted(_PRODUCE_DIR.rglob("*.py"))
        for number, line in enumerate(py.read_text(encoding="utf-8").splitlines(), start=1)
        if url.search(line.replace(dialect, "")) or any(match.group() not in profile_saids
                                                        for match in aid.finditer(line))
    ]
    assert found == [], f"the produce half carries a witness of its own (@0wrjurj0): {found}"


# --- X7: the fixture kit may import either bundle, and nothing else moved ---


def test_the_fixture_kit_may_import_either_bundle():
    """X7. `heti.testing` sits above both bundles, so importing produce is permitted there.

    The rule is one-directional, and the direction is what matters: the kit may reach into either
    bundle, and neither bundle may reach the kit. A published fixture kit that a bundle imported
    would make adversarial test material part of the runtime.
    """
    script = (
        "import heti.testing\n"
        "import heti.anchored.produce\n"
        "import heti.anchored.consume\n"
        "print('ok')\n"
    )
    finished = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True)
    assert finished.returncode == 0, finished.stderr
    assert finished.stdout.strip() == "ok"

    reversed_imports = [
        f"{py.name} imports {name}"
        for directory in (_PRODUCE_DIR, _CONSUME_DIR, _SRC / "ephemeral")
        for py in sorted(directory.rglob("*.py"))
        for name in _imported(py, _anchor_for(py))
        if name == _TESTING or name.startswith(f"{_TESTING}.")
    ]
    assert reversed_imports == [], f"a bundle imported the fixture kit: {reversed_imports}"


def test_the_fixture_kit_reaches_nothing_in_heti_beyond_the_bundles():
    """X7's "nothing else changed" half, now that there is a second bundle to reach into.

    The allowance is for the two bundles and the shared error machinery, and it stays that size.
    """
    allowed = ("heti.errors", "heti.anchored", "heti.ephemeral", "heti.testing")
    strays = [
        f"{py.name} imports {name}"
        for py in sorted((_SRC / "testing").rglob("*.py"))
        for name in _imported(py, _anchor_for(py))
        if name.startswith("heti.") and not name.startswith(allowed)
    ]
    assert strays == [], f"the fixture kit reached somewhere new inside heti: {strays}"


# --- X8: every public method on the produce surface is keyword-only ---


def test_every_public_method_on_the_produce_surface_is_keyword_only():
    """X8. Structural over the signature set: nothing but ``self`` or ``cls`` may be positional.

    The first convention `heti.ephemeral` established and the anchored bundle inherits
    (`docs/history/anchored-api.md` §1). It is checked here rather than reviewed because the cost of losing
    it is asymmetric: a positional parameter added once is a compatibility promise heti then has to
    keep forever, and reordering keyword-only parameters stays free.
    """
    published = _published(_produce_modules(), _PRODUCE)
    positional = []
    for name, member in sorted(published.items()):
        members = [(name, member)] if not inspect.isclass(member) else [
            (f"{name}.{inner}", found) for inner, found in _public_members(member)
        ]
        for label, found in members:
            signature = _signature_of(found)
            if signature is None:
                continue
            for index, parameter in enumerate(signature.parameters.values()):
                if index == 0 and parameter.name in ("self", "cls"):
                    continue
                if parameter.kind in (
                    inspect.Parameter.POSITIONAL_ONLY,
                    inspect.Parameter.POSITIONAL_OR_KEYWORD,
                ):
                    positional.append(f"{label}({parameter.name})")
    assert positional == [], f"the keyword-only convention was broken at: {positional}"


def test_the_published_produce_surface_is_not_empty():
    """X8 and X9 both sweep a discovered set, so the sweep has to be shown to find something.

    A discovery bug — a renamed package, an ``__all__`` that stopped being read — would otherwise
    turn both of them into tests that assert an empty list is empty.
    """
    published = _published(_produce_modules(), _PRODUCE)
    assert {"Facet", "Lockbox", "OwnFacet", "OtherFacet"} <= set(published)
    assert any(inspect.isclass(member) for member in published.values())


# --- X9: plain data crosses the boundary ---


def _is_plain(value, published):
    """Whether a value is of a kind heti is willing to hand across its boundary.

    ``str``, ``bytes``, tuples and frozen dataclasses are the row's list; ``bool``, ``int`` and
    ``None`` are the scalars those dataclasses are made of. heti's own published classes are
    allowed because a facet is a handle heti publishes on purpose, not data pretending to be plain.
    A mutable container is not on the list: a returned ``list`` or ``dict`` is shared state, and
    the caller mutating it changes what heti thinks it said.
    """
    if isinstance(value, (str, bytes, bool, int, tuple, type(None))):
        return True
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return value.__dataclass_params__.frozen
    return isinstance(value, tuple(m for m in published.values() if inspect.isclass(m)))


async def test_only_plain_data_and_heti_types_come_back_from_a_live_lockbox(party):
    """X9. Checked against the real returned values, because annotations lie and values cannot.

    Recursively: a mutable list inside a tuple, or an unfrozen dataclass in a field, has crossed
    the boundary as surely as one returned outright (`docs/history/anchored-api.md` §1, @9ezdh7cn).
    """
    box, facets = party
    published = _published(_produce_modules(), _PRODUCE)
    wrong = []
    for label, value in await _crossing_values(box, facets):
        for where, part in _parts_of(label, value):
            if not _is_plain(part, published):
                wrong.append(f"{where} is {type(part).__module__}.{type(part).__name__}")
    assert wrong == [], f"something other than plain data crossed the boundary: {wrong}"


async def test_a_returned_collection_cannot_be_mutated_by_its_caller(party):
    """X9's reason for naming tuples rather than sequences: the return is not shared state.

    A caller that can append to what ``facets()`` returned is a caller that can change what a later
    reader believes about the party, without heti's knowledge.
    """
    box, _ = party
    facets = box.facets()
    assert isinstance(facets, tuple)
    with pytest.raises(AttributeError):
        facets.append(None)
    assert isinstance(box.facet(aid=facets[0].aid).key_state.keys, tuple)


def test_the_lockbox_module_publishes_no_mutable_shared_default():
    """X9's static companion: a module-level mutable that a return could alias.

    The registry of claimed paths is private and deliberately so; a *published* mutable would be a
    return value with two owners.
    """
    shared = [
        name
        for name, value in vars(lockbox_module).items()
        if not name.startswith("_") and isinstance(value, (list, dict, set, bytearray))
    ]
    assert shared == [], f"the lockbox module publishes mutable state: {shared}"
