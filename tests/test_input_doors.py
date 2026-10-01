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

SRC = pathlib.Path(__file__).resolve().parent.parent / "src" / "heti"

#: The httpx client methods that read a whole response body into memory before returning.
WHOLE_BODY_VERBS = frozenset({"get", "post", "put", "patch", "delete", "head", "options",
                              "request", "send"})

#: How a streamed response can still be read whole, or decoded, so that the stream bounds nothing.
#: A stream read only with ``aiter_raw()``, or not read at all, passes.
WHOLE_OR_DECODED_CALLS = frozenset({"aread", "read", "aiter_bytes", "aiter_text", "aiter_lines",
                                    "json"})
WHOLE_BODY_ATTRIBUTES = frozenset({"content", "text"})

#: (module path relative to src/heti, function name) -> why it may differ. Empty is the goal.
EXEMPT: dict[tuple[str, str], str] = {}


def _modules() -> list[pathlib.Path]:
    return sorted(SRC.rglob("*.py"))


def _imports_httpx(tree: ast.AST) -> bool:
    return any(
        (isinstance(node, ast.Import) and any(a.name == "httpx" for a in node.names))
        or (isinstance(node, ast.ImportFrom) and node.module == "httpx")
        for node in ast.walk(tree)
    )


def _client_names(function: ast.AST) -> set[str]:
    """Names a function binds to an httpx client: ``async with httpx.AsyncClient(...) as c``,
    plus the conventional ``client`` parameter and ``self.client`` attribute an injected client
    arrives under."""
    names = {"client"}
    for node in ast.walk(function):
        if isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                call = item.context_expr
                if (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
                        and call.func.attr in ("AsyncClient", "Client")
                        and isinstance(item.optional_vars, ast.Name)):
                    names.add(item.optional_vars.id)
    return names


def _receiver(call: ast.Call) -> str | None:
    target = call.func.value
    if isinstance(target, ast.Name):
        return target.id
    if isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name) \
            and target.value.id == "self":
        return target.attr
    return None


def _calls(function: ast.AST, attr: str):
    return [node for node in ast.walk(function)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
            and node.func.attr == attr]


def violations(source: str, where: str) -> list[str]:
    """Every unbounded HTTP read in one module's source, as ``where:line function: why``."""
    tree = ast.parse(source)
    if not _imports_httpx(tree):
        return []
    functions = [node for node in ast.walk(tree)
                 if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))]
    found = []
    for function in functions:
        if (where, function.name) in EXEMPT:
            continue
        clients = _client_names(function)
        streams = [c for c in _calls(function, "stream") if _receiver(c) in clients]
        for verb in WHOLE_BODY_VERBS:
            for call in _calls(function, verb):
                if _receiver(call) not in clients:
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

_NOT_HTTP = '''
def lookup(client, key):
    return client.get(key)
'''


def test_the_detector_catches_a_whole_body_read_under_any_client_name():
    assert violations(_UNBOUNDED, "x.py") == [
        "x.py:5 fetch: client.get() reads the whole body before anything counts it; "
        "use client.stream()"]
    assert len(violations(_INJECTED, "x.py")) == 1


def test_the_detector_catches_a_stream_that_is_read_whole():
    (found,) = violations(_STREAMED_BUT_DECODED, "x.py")
    assert ".aread" in found


def test_the_detector_passes_a_bounded_read_and_ignores_modules_without_httpx():
    assert violations(_BOUNDED, "x.py") == []
    assert violations(_DELEGATED, "x.py") == []
    assert violations(_NOT_HTTP, "x.py") == []
