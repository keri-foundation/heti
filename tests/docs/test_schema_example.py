"""The schema how-to runs exactly as written (`this.i` @547d7v4e).

``docs/guides/schemas.md`` teaches a newcomer the shape of an ACDC schema and the path
from its unsaidified form to a credential issued under it. A document like that rots silently,
so this test does not restate its steps: it pulls the ``python`` fences out of the README and runs
them in order, in one namespace, from the repository root — the way a reader would paste them.
Anything the steps need has to be in the document, because nothing else is in the namespace.
"""

import copy
import json
import re
import tempfile
from pathlib import Path

import pytest
from keri.core.coring import Saider
from keri.core.counting import Counter
from keri.core.serdering import SerderACDC
from keri.kering import Version

from heti.anchored.consume import saidify
from heti.anchored.produce import Lockbox, errors, new_passcode, new_recovery_code

REPO = Path(__file__).resolve().parents[2]
README = REPO / "docs" / "guides" / "schemas.md"
EXAMPLE = REPO / "docs" / "examples" / "schemas" / "membership.json"

GENUS = bytes(Counter.makeGVC(version=Version))
"""The genus pin every artifact heti emits opens with (@4ixjgb)."""

FENCE = re.compile(r"^```python\n(.*?)^```$", re.MULTILINE | re.DOTALL)


def _blocks() -> list[str]:
    """The README's python fences, in reading order. Other fences are illustration only."""
    return FENCE.findall(README.read_text(encoding="utf-8"))


@pytest.fixture
def walked(tmp_path, monkeypatch):
    """The namespace left behind by running every README step, in order, as a reader would."""
    monkeypatch.chdir(REPO)
    # The README puts its lockbox under tempfile.mkdtemp(); pin that here so it lands in tmp_path.
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    namespace = {"__name__": "readme"}
    try:
        for number, block in enumerate(_blocks(), start=1):
            exec(compile(block, f"{README.name} block {number}", "exec"), namespace)
        yield namespace
    finally:
        box = namespace.get("box")
        if isinstance(box, Lockbox):
            box.close()


def test_the_readme_has_steps_to_run():
    assert len(_blocks()) >= 4


def test_the_checked_in_schema_is_unsaidified():
    assert json.loads(EXAMPLE.read_text(encoding="utf-8"))["$id"] == ""


def test_saidifying_fills_only_the_id_and_it_reproduces(walked):
    schema, said = walked["schema"], walked["said"]
    assert Saider(qb64=said).qb64 == said
    assert schema["$id"] == said
    assert saidify(schema, label="$id")["$id"] == said
    assert {**schema, "$id": ""} == json.loads(EXAMPLE.read_text(encoding="utf-8"))


def test_the_said_the_readme_prints_is_the_one_the_file_has(walked):
    assert f"`said` is `{walked['said']}`" in README.read_text(encoding="utf-8")


def test_the_lockbox_learns_the_schema(walked, tmp_path):
    box = walked["box"]
    assert Path(box.path).resolve().is_relative_to(tmp_path.resolve())
    assert box.closed
    assert walked["learned"] == walked["said"]


def test_a_credential_issued_under_it_names_it(walked):
    acdc = walked["issued"].acdc
    assert acdc.startswith(GENUS)
    serder = SerderACDC(raw=acdc[len(GENUS):])
    assert serder.sad["s"] == walked["said"]
    assert serder.sad["a"]["i"] == walked["member"].aid
    assert serder.sad["i"] == walked["issuer"].aid


async def test_the_same_schema_serves_a_registry(walked, tmp_path):
    """The README says `rd` is optional so one schema serves both ways of issuing; hold it to that."""
    with Lockbox.create(path=str(tmp_path / "registry"), passcode=new_passcode(),
                        recovery=new_recovery_code()) as other:
        said = other.learn_schema(raw=json.dumps(walked["schema"]).encode())
        issuer = await other.mint(witnesses=(), toad=0)
        member = await other.mint(witnesses=(), toad=0)
        issued = await issuer.issue(schema=said, issuee=member.aid, attributes={
            "dt": "2026-10-09T12:00:00+00:00", "memberName": "Ada Lovelace", "role": "member"})
        sad = SerderACDC(raw=issued.acdc[len(GENUS):]).sad
        assert (sad["s"], sad["rd"]) == (said, issued.regid)


def test_an_edited_schema_that_was_not_resaidified_is_refused(walked, tmp_path, raises_code):
    tampered = copy.deepcopy(walked["schema"])
    attributes = tampered["properties"]["a"]["oneOf"][1]["properties"]
    attributes["role"]["enum"].append("president")
    with Lockbox.create(path=str(tmp_path / "other"), passcode=new_passcode(),
                        recovery=new_recovery_code()) as other:
        with raises_code(errors.MALFORMED_SCHEMA):
            other.learn_schema(raw=json.dumps(tampered).encode())
        assert other.schemas() == ()


def test_the_schema_the_page_shows_is_the_file():
    """The page reproduces membership.json so a reader without a checkout can see it; it must not
    drift from the file the tutorial and the suite read."""
    shown = re.findall(r"^```json\n(.*?)^```$", README.read_text(encoding="utf-8"), re.M | re.S)
    assert len(shown) == 1
    assert json.loads(shown[0]) == json.loads(EXAMPLE.read_text(encoding="utf-8"))
