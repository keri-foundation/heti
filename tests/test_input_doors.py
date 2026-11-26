"""The HTTP door set is kept complete by this test, not by memory (tick 4jvf).

`dev/standards/input-handling.md` says nothing crosses a boundary unbounded, every input kind
enters through a named door, and the set of doors is kept complete by a test. For HTTP the
failure has one shape: an httpx call that reads the whole body before anything counts it. A
non-streaming ``client.get``/``put``/``request`` returns a response whose ``.content`` is already
in memory, so a size check after it bounds nothing (`this.i` @43yrwwmz). Every HTTP read therefore
goes through ``client.stream(...)`` (or ``send(..., stream=True)``), and a streamed body is taken
off with ``aiter_raw()`` — raw, because a decoded read counts bytes heti manufactured — or not
read at all. That the raw read stops at a cap is each door's own test; this one keeps the set of
doors complete.

The technique is ``tests/test_config_quarantine.py``'s: walk the AST of every source file, so a
new module or a new call is covered with no edit here. A site that genuinely must differ goes in
``EXEMPT`` with its reason, and an exemption that no longer matches anything fails too.
"""

from __future__ import annotations

import ast
import pathlib

import pytest

SRC = pathlib.Path(__file__).resolve().parent.parent / "src" / "heti"

#: The httpx client methods that read a whole response body into memory before returning.
WHOLE_BODY_VERBS = frozenset({"get", "post", "put", "patch", "delete", "head", "options",
                              "request", "send"})

#: How a streamed response can still be read whole, or decoded, so that the stream bounds nothing.
#: A stream read only with ``aiter_raw()``, or not read at all, passes.
WHOLE_OR_DECODED_CALLS = frozenset({"aread", "read", "aiter_bytes", "aiter_text", "aiter_lines",
                                    "iter_bytes", "iter_text", "iter_lines", "json"})
WHOLE_BODY_ATTRIBUTES = frozenset({"content", "text"})

#: (module path relative to src/heti, function name) -> why it may differ. Empty is the goal.
EXEMPT: dict[tuple[str, str], str] = {}


def _modules() -> list[pathlib.Path]:
    return sorted(SRC.rglob("*.py"))


def _httpx_names(tree: ast.AST) -> tuple[set[str], set[str]]:
    """What this module calls httpx, and what it calls httpx's client classes.

    Resolved from its imports, because ``import httpx as h`` and ``from httpx import AsyncClient
    as C`` are ordinary syntax, and a detector matching only the spelling ``httpx.AsyncClient``
    is walked past by either (Copilot on #25)."""
    modules, classes = set(), set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(a.asname or a.name for a in node.names if a.name == "httpx")
        elif isinstance(node, ast.ImportFrom) and node.module == "httpx":
            classes.update(a.asname or a.name for a in node.names
                           if a.name in ("AsyncClient", "Client"))
    return modules, classes


def _imported_verbs(tree: ast.AST) -> set[str]:
    """``from httpx import get [as g]``: the whole-body shortcuts, called by a bare name."""
    return {a.asname or a.name for node in ast.walk(tree)
            if isinstance(node, ast.ImportFrom) and node.module == "httpx"
            for a in node.names if a.name in WHOLE_BODY_VERBS}


def _is_httpx_client(node, httpx_names) -> bool:
    """An httpx client class, as a constructor call or an annotation, under any imported name."""
    modules, classes = httpx_names
    if isinstance(node, ast.BinOp):  # an annotation, ``httpx.AsyncClient | None``
        return (_is_httpx_client(node.left, httpx_names)
                or _is_httpx_client(node.right, httpx_names))
    if isinstance(node, ast.Call):
        node = node.func
    if isinstance(node, ast.Name):
        return node.id in classes
    return (isinstance(node, ast.Attribute) and node.attr in ("AsyncClient", "Client")
            and isinstance(node.value, ast.Name) and node.value.id in modules)


def _client_names(function: ast.AST, tree: ast.AST, httpx_names) -> set[str]:
    """Every name a function may hold an httpx client under.

    By binding, not by convention alone: a ``with httpx.AsyncClient(...) as c`` target, an
    assignment from that constructor, a parameter annotated as a client, and any attribute a
    class in the module annotates as one (reached as ``self.<name>``). ``client`` is included
    as well, because an UNANNOTATED injected client cannot be recognised by type; that is the
    convention this test enforces — inject a client annotated, or under the name ``client``.
    ``httpx`` itself is a receiver too, for the module-level ``httpx.get(...)`` shortcuts."""
    names = {"client", "self.client", *httpx_names[0]}
    for node in ast.walk(function):
        if isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                if _is_httpx_client(item.context_expr, httpx_names) \
                        and isinstance(item.optional_vars, ast.Name):
                    names.add(item.optional_vars.id)
        elif isinstance(node, ast.Assign) and _is_httpx_client(node.value, httpx_names):
            names.update(_bound(t) for t in node.targets)
        elif isinstance(node, ast.arg) and node.annotation is not None \
                and _is_httpx_client(node.annotation, httpx_names):
            names.add(node.arg)
    for node in ast.walk(tree):  # a client a class keeps, set up in one method, used in another
        if isinstance(node, ast.ClassDef):
            for field in node.body:
                if isinstance(field, ast.AnnAssign) and isinstance(field.target, ast.Name) \
                        and _is_httpx_client(field.annotation, httpx_names):
                    names.add(f"self.{field.target.id}")
        elif isinstance(node, ast.Assign) and _is_httpx_client(node.value, httpx_names):
            names.update(_bound(t) for t in node.targets if isinstance(t, ast.Attribute))
    names.discard(None)
    return names


def _bound(target) -> str | None:
    """The receiver spelling an assignment target binds: ``c``, or ``self.c``."""
    if isinstance(target, ast.Name):
        return target.id
    if isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name) \
            and target.value.id == "self":
        return f"self.{target.attr}"
    return None


def _receiver(call: ast.Call) -> str | None:
    target = call.func.value
    if isinstance(target, ast.Name):
        return target.id
    if isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name) \
            and target.value.id == "self":
        return f"self.{target.attr}"
    return None


def _calls(function: ast.AST, attr: str):
    return [node for node in ast.walk(function)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
            and node.func.attr == attr]


def violations(source: str, where: str) -> list[str]:
    """Every unbounded HTTP read in one module's source, as ``where:line function: why``."""
    tree = ast.parse(source)
    if not any((isinstance(node, ast.Import) and any(a.name == "httpx" for a in node.names))
               or (isinstance(node, ast.ImportFrom) and node.module == "httpx")
               for node in ast.walk(tree)):
        return []
    # Gated on ANY httpx import, not on binding a client class: a module importing only
    # Response for an annotation can still take an injected `client` and call client.get().
    httpx_names = _httpx_names(tree)
    verbs = _imported_verbs(tree)
    functions = [node for node in ast.walk(tree)
                 if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))]
    found = []
    for function in functions:
        if (where, function.name) in EXEMPT:
            continue
        clients = _client_names(function, tree, httpx_names)
        streams = [c for c in _calls(function, "stream") if _receiver(c) in clients]
        for call in ast.walk(function):
            if isinstance(call, ast.Call) and isinstance(call.func, ast.Name) \
                    and call.func.id in verbs:
                found.append(f"{where}:{call.lineno} {function.name}: httpx.{call.func.id}() "
                             f"reads the whole body before anything counts it; use "
                             f"client.stream()")
        for verb in WHOLE_BODY_VERBS:
            for call in _calls(function, verb):
                # ``httpx.AsyncClient().get(url)``: the constructor is the receiver itself.
                if _receiver(call) not in clients \
                        and not _is_httpx_client(call.func.value, httpx_names):
                    continue
                if any(k.arg == "stream" and isinstance(k.value, ast.Constant) and k.value.value
                       for k in call.keywords):
                    streams.append(call)
                    continue
                found.append(f"{where}:{call.lineno} {function.name}: client.{verb}() reads "
                             f"the whole body before anything counts it; use client.stream()")
        if not streams:
            continue
        called = {id(node.func) for node in ast.walk(function) if isinstance(node, ast.Call)}
        for node in ast.walk(function):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                    and node.func.attr in WHOLE_OR_DECODED_CALLS:
                read = node.func.attr
            elif isinstance(node, ast.Attribute) and id(node) not in called \
                    and node.attr in WHOLE_BODY_ATTRIBUTES:
                read = node.attr
            else:
                continue
            found.append(f"{where}:{node.lineno} {function.name}: streams a response, then "
                         f"reads it with .{read}, which is whole or decoded; read it with "
                         f"aiter_raw() and stop at a cap")
    return found


def test_every_http_read_in_heti_is_bounded():
    found = []
    for path in _modules():
        where = str(path.relative_to(SRC))
        found += violations(path.read_text(), where)
    assert not found, "\n".join(found)


def test_every_exemption_still_names_a_function():
    """An exemption outliving its site would silently cover whatever takes the name next."""
    for where, name in EXEMPT:
        tree = ast.parse((SRC / where).read_text())
        assert any(isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == name
                   for n in ast.walk(tree)), (where, name)


# --- the detector itself, so a passing suite means something ---

_UNBOUNDED = '''
import httpx
async def fetch(url):
    async with httpx.AsyncClient() as http:
        answer = await http.get(url)
    return answer.content
'''

_STREAMED_BUT_DECODED = '''
import httpx
async def fetch(client, url):
    async with client.stream("GET", url) as answer:
        return await answer.aread()
'''

_INJECTED = '''
import httpx
class W:
    async def fetch(self, url):
        return await self.client.put(url)
'''

_DELEGATED = '''
import httpx
async def _read(answer, cap):
    held = bytearray()
    async for chunk in answer.aiter_raw():
        held += chunk
        if len(held) >= cap:
            break
    return bytes(held)
async def fetch(url, cap):
    async with httpx.AsyncClient() as client:
        answer = await client.send(client.build_request("POST", url), stream=True)
        return await _read(answer, cap)
'''

_BOUNDED = '''
import httpx
async def fetch(url, cap):
    async with httpx.AsyncClient() as client:
        async with client.stream("GET", url) as answer:
            held = bytearray()
            async for chunk in answer.aiter_raw():
                held += chunk
                if len(held) > cap:
                    raise ValueError
    return bytes(held)
'''

_ANNOTATED = '''
import httpx
async def fetch(http: httpx.AsyncClient, url):
    return await http.get(url)
'''

_MODULE_LEVEL = '''
import httpx
def fetch(url):
    return httpx.get(url)
'''

_ASSIGNED = '''
import httpx
async def fetch(url):
    http = httpx.AsyncClient()
    return await http.post(url)
'''

_FIELD = '''
import httpx
class W:
    session: httpx.AsyncClient | None = None
    async def fetch(self, url):
        return await self.session.get(url)
'''

_SET_ON_SELF = '''
import httpx
class W:
    def __init__(self):
        self.http = httpx.AsyncClient()
    async def fetch(self, url):
        return await self.http.get(url)
'''

_FIELD_NAME_ELSEWHERE = '''
import httpx
class W:
    session: httpx.AsyncClient | None = None
def lookup(session, key):
    return session.get(key)
'''

_FROM_IMPORT = '''
from httpx import AsyncClient
async def fetch(url):
    http = AsyncClient()
    return await http.get(url)
'''

_ALIASED_CLASS = '''
from httpx import AsyncClient as Web
async def fetch(url):
    async with Web() as http:
        return await http.put(url)
'''

_ALIASED_MODULE = '''
import httpx as h
async def fetch(url):
    return h.get(url)
'''

_OTHER_IMPORT = '''
from httpx import Response
async def fetch(client, url) -> Response:
    return await client.get(url)
'''

_IMPORTED_VERB = '''
from httpx import get as fetch_url
def fetch(url):
    return fetch_url(url)
'''

_SYNC_DECODED = '''
import httpx
def fetch(url):
    with httpx.Client() as http:
        with http.stream("GET", url) as answer:
            return b"".join(answer.iter_bytes())
'''

_CONSTRUCTED_INLINE = '''
import httpx
async def fetch(url):
    return await httpx.AsyncClient().get(url)
'''

_NOT_HTTP = '''
def lookup(client, key):
    return client.get(key)
'''


def test_the_detector_catches_a_whole_body_read_under_any_client_name():
    assert violations(_UNBOUNDED, "x.py") == [
        "x.py:5 fetch: client.get() reads the whole body before anything counts it; "
        "use client.stream()"]
    assert len(violations(_INJECTED, "x.py")) == 1


@pytest.mark.parametrize("source", [_ANNOTATED, _MODULE_LEVEL, _ASSIGNED, _FIELD, _SET_ON_SELF,
                                    _FROM_IMPORT, _ALIASED_CLASS, _ALIASED_MODULE,
                                    _OTHER_IMPORT, _IMPORTED_VERB, _SYNC_DECODED,
                                    _CONSTRUCTED_INLINE])
def test_the_detector_catches_a_client_under_any_binding(source):
    """Copilot on #25: matching the name ``client`` alone let another name walk past."""
    assert len(violations(source, "x.py")) == 1


def test_the_detector_catches_a_stream_that_is_read_whole():
    (found,) = violations(_STREAMED_BUT_DECODED, "x.py")
    assert ".aread" in found


def test_the_detector_passes_a_bounded_read_and_ignores_modules_without_httpx():
    assert violations(_BOUNDED, "x.py") == []
    assert violations(_DELEGATED, "x.py") == []
    assert violations(_NOT_HTTP, "x.py") == []
    assert violations(_FIELD_NAME_ELSEWHERE, "x.py") == [], "a field name is self.<name> only"


# --- issuance content: the second door set (@48xdg2s2, tick 6hq6) ---
#
# Every verb that builds a credential from caller content takes it under one of these names, and
# every such public verb either calls the issuance door as the first thing it does — after its
# own imports — passing it every content input it takes, or hands the content to a function that
# does. The door's own bounds are tests/produce/test_issuance_bounds.py; this keeps the set of
# verbs that reach it complete, so a new verb taking `attributes` is red until it is bounded.

#: The parameter names that carry credential content into a verb. Any public function taking
#: one of them is a door or a delegate.
ISSUANCE_INPUTS = frozenset({"attributes", "aggregate", "edge", "rules"})

#: What a door must pass on to the bound, whichever of these it takes: everything the ACDC carries.
ISSUANCE_CONTENT = ISSUANCE_INPUTS | {"schema", "issuee", "nonce"}

ISSUANCE_DOOR = "_bounded_issuance"

#: (module, qualified name) -> the (module, qualified name) it hands its content to, which must
#: be a door. A method is named ``Class.method``.
ISSUANCE_DELEGATES: dict[tuple[str, str], tuple[str, str]] = {
    ("anchored/produce/facets.py", "OwnFacet.issue"):
        ("anchored/produce/registries.py", "Registry._issue_blinded"),
    ("anchored/produce/facets.py", "OwnFacet.issue_direct"):
        ("anchored/produce/registries.py", "issue_direct"),
    ("anchored/produce/grouping.py", "Membership.propose_issuance"):
        ("anchored/produce/grouping.py", "propose_issuance"),
}

#: (module, function) -> why a public function taking one of the names above builds no credential.
#: The census matches on parameter names, so a verb that shares one without building an ACDC is
#: named here with its reason, and an exemption that no longer names a function fails.
ISSUANCE_EXEMPT: dict[tuple[str, str], str] = {
    ("anchored/produce/facets.py", "OwnFacet.exchange"):
        "builds a KERI exn, not an ACDC; exchanging.py bounds its body (EXCHANGE_OVERSIZE)",
    ("anchored/produce/facets.py", "OwnFacet.exchange_async"):
        "exchange, awaited; the same exn body and the same bound",
    ("anchored/produce/verifying.py", "_Walker.leaf"):
        "a chain verifier's hook: its edge is one under verification, never content to build",
}


def _functions(tree: ast.AST) -> list:
    return [node for node in ast.walk(tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))]


def _qualified(tree: ast.AST) -> list[tuple[str, ast.AST]]:
    """Every function in ``tree`` with its qualified name: ``Class.method`` for a method, so a
    module function and a method that share a name are two verbs, not one defined twice."""
    found = []

    def walk(node, prefix):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.ClassDef):
                walk(child, prefix + (child.name,))
            elif isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                found.append((".".join(prefix + (child.name,)), child))
                walk(child, prefix + (child.name,))
            else:
                walk(child, prefix)  # a def under an if or a try is still a def of this scope

    walk(tree, ())
    return found


def _parameters(function) -> set[str]:
    arguments = function.args
    return {a.arg for a in arguments.posonlyargs + arguments.args + arguments.kwonlyargs}


def _calls_named(function, name: str) -> list[ast.Call]:
    return [node for node in ast.walk(function) if isinstance(node, ast.Call)
            and ((isinstance(node.func, ast.Name) and node.func.id == name)
                 or (isinstance(node.func, ast.Attribute) and node.func.attr == name))]


def _door_violation(function, where: str, name: str) -> str | None:
    """Why ``function`` is not a door, or None when it is one."""
    body = list(function.body)
    if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant) \
            and isinstance(body[0].value.value, str):
        body = body[1:]  # the docstring
    while body and isinstance(body[0], (ast.Import, ast.ImportFrom)):
        body = body[1:]
    first = body[0].value if body and isinstance(body[0], ast.Expr) else None
    if not (isinstance(first, ast.Call) and first in _calls_named(body[0], ISSUANCE_DOOR)):
        return (f"{where}:{function.lineno} {name}: takes credential content and does "
                f"not call {ISSUANCE_DOOR}() as the first thing it does")
    passed = {k.arg for k in first.keywords
              if isinstance(k.value, ast.Name) and k.value.id == k.arg}
    missing = sorted((_parameters(function) & ISSUANCE_CONTENT) - passed)
    if missing:
        return (f"{where}:{function.lineno} {name}: does not hand {', '.join(missing)} "
                f"to {ISSUANCE_DOOR}()")
    return None


def issuance_violations(sources: dict[str, str],
                        delegates: dict[tuple[str, str], tuple[str, str]],
                        exempt=frozenset()) -> list[str]:
    """Every verb taking credential content that does not bound it, across ``sources``."""
    trees = {where: ast.parse(source) for where, source in sources.items()}
    defined: dict[tuple[str, str], list] = {}
    for where, tree in trees.items():
        for name, function in _qualified(tree):
            defined.setdefault((where, name), []).append(function)
    found = []
    for (where, name), functions in sorted(defined.items()):
        public = not name.rsplit(".", 1)[-1].startswith("_") and any(
            _parameters(f) & ISSUANCE_INPUTS for f in functions)
        if (not public and (where, name) not in delegates.values()) or (where, name) in exempt:
            continue
        if len(functions) > 1:
            found.append(f"{where} {name}: defined twice, so the census cannot tell which is "
                         f"the door; give one of them another name")
            continue
        (function,) = functions
        target = delegates.get((where, name))
        if target is None:
            if (violation := _door_violation(function, where, name)) is not None:
                found.append(violation)
            continue
        if not _calls_named(function, target[1].rsplit(".", 1)[-1]):
            found.append(f"{where}:{function.lineno} {name}: is listed as delegating to "
                         f"{target[1]}, and does not call it")
        if target in delegates:
            found.append(f"{where} {name}: delegates to {target[1]}, which delegates again; "
                         f"name the door itself")
        elif target not in defined:
            found.append(f"{where} {name}: delegates to {target[1]}, which {target[0]} does "
                         f"not define")
    return found


def test_every_verb_taking_credential_content_bounds_it():
    sources = {str(path.relative_to(SRC)): path.read_text() for path in _modules()}
    found = issuance_violations(sources, ISSUANCE_DELEGATES, ISSUANCE_EXEMPT)
    assert not found, "\n".join(found)


def test_every_issuance_exemption_still_names_a_function():
    """An exemption outliving its site would silently cover whatever takes the name next."""
    for where, name in ISSUANCE_EXEMPT:
        tree = ast.parse((SRC / where).read_text())
        assert any(name == qualified for qualified, _ in _qualified(tree)), (where, name)


def test_an_exempt_verb_is_not_counted_as_a_missing_door():
    assert issuance_violations({"x.py": _NO_DOOR}, {}, {("x.py", "issue")}) == []


def test_the_issuance_census_finds_the_verbs_it_exists_for():
    """A census that matched nothing would pass forever; these four doors are the ones @48xdg2s2
    names, so losing one from the walk is a change somebody has to make on purpose."""
    doors = set()
    for path in _modules():
        where = str(path.relative_to(SRC))
        for name, function in _qualified(ast.parse(path.read_text())):
            if _calls_named(function, ISSUANCE_DOOR) and function.name != ISSUANCE_DOOR:
                doors.add((where, name))
    assert {("anchored/produce/registries.py", "Registry._issue_blinded"),
            ("anchored/produce/registries.py", "issue_direct"),
            ("anchored/produce/facets.py", "OwnFacet.issue_signed"),
            ("anchored/produce/grouping.py", "propose_issuance")} <= doors


_NO_DOOR = '''
def issue(*, schema, attributes):
    return dict(attributes)
'''

_DOOR_LATE = '''
def issue(*, schema, attributes):
    held = dict(attributes)
    _bounded_issuance(schema=schema, attributes=attributes)
'''

_DOOR_PARTIAL = '''
def issue(*, schema, attributes, edge=None):
    """Docstring."""
    from . import registries
    registries._bounded_issuance(schema=schema, attributes=attributes)
'''

_DOOR = '''
def issue(*, schema, attributes, edge=None):
    """Docstring."""
    from . import registries
    registries._bounded_issuance(schema=schema, attributes=attributes, edge=edge)
    return dict(attributes)
'''

_PRIVATE = '''
def _minted(schemer, attributes):
    return dict(attributes)
'''

_DELEGATE = '''
def issue(*, attributes):
    return _issue(attributes=attributes)
def _issue(*, attributes):
    _bounded_issuance(attributes=attributes)
'''

_TWICE = '''
def issue(*, attributes):
    _bounded_issuance(attributes=attributes)
if True:
    def issue(*, attributes):
        return dict(attributes)
'''

_SAME_NAME_TWO_CLASSES = '''
class A:
    def issue(self, *, attributes):
        _bounded_issuance(attributes=attributes)
class B:
    def issue(self, *, attributes):
        return dict(attributes)
'''


def test_the_issuance_census_catches_a_verb_that_skips_or_delays_the_door():
    (found,) = issuance_violations({"x.py": _NO_DOOR}, {})
    assert "does not call _bounded_issuance()" in found
    (found,) = issuance_violations({"x.py": _DOOR_LATE}, {})
    assert "first thing" in found
    (found,) = issuance_violations({"x.py": _DOOR_PARTIAL}, {})
    assert "does not hand edge" in found
    (found,) = issuance_violations({"x.py": _SAME_NAME_TWO_CLASSES}, {})
    assert "B.issue" in found and "does not call _bounded_issuance()" in found
    found = issuance_violations({"x.py": _TWICE}, {})
    assert any("defined twice" in line for line in found)


def test_the_issuance_census_passes_a_door_and_ignores_private_helpers():
    assert issuance_violations({"x.py": _DOOR}, {}) == []
    assert issuance_violations({"x.py": _PRIVATE}, {}) == []
    assert issuance_violations({"x.py": _DELEGATE}, {("x.py", "issue"): ("x.py", "_issue")}) == []


def test_the_issuance_census_checks_what_a_delegate_names():
    found = issuance_violations({"x.py": _NO_DOOR}, {("x.py", "issue"): ("x.py", "_issue")})
    assert any("does not call it" in line for line in found)
    found = issuance_violations({"x.py": _DELEGATE}, {("x.py", "issue"): ("y.py", "_issue")})
    assert any("does not define" in line for line in found)
    found = issuance_violations({"x.py": _DELEGATE}, {("x.py", "issue"): ("x.py", "_issue"),
                                                     ("x.py", "_issue"): ("x.py", "issue")})
    assert any("delegates again" in line for line in found)
    # A named delegate that is not a door is caught as a door violation of its own.
    found = issuance_violations({"x.py": _DELEGATE.replace(
        "_bounded_issuance(attributes=attributes)", "return attributes")},
        {("x.py", "issue"): ("x.py", "_issue")})
    assert any("_issue" in line and "first thing" in line for line in found)
