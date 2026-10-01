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
