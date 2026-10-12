"""The schema tier's two states, and the pointer that is the difference (`this.i` @7xfg5kqq).

A schema is KNOWN when its bytes are in the store and their SAID reproduces, and POINTED AT when
this lockbox holds an OOBI for a SAID nobody has resolved yet. Resolution moves a schema from the
second state to the first and is the only way to reach it, so immutability is untouched: a schema
is still learned once and never updated.

**The host here is the produce suite's own ``Relay``, in the one mode that needs no witness behind
it.** A schema OOBI is an unauthenticated GET whose answer is self-verifying — its SAID reproduces
from the bytes or the bytes are refused — so there is no keripy machinery on the serving side for a
real witness to exercise, and standing one up would buy nothing this module could observe. What
must be real is the socket, the HTTP framing and the ways a host fails, and ``Relay`` already is
all three: ``CANNED`` answers 200 with whatever body a test sets, ``DROP`` accepts the connection
and says nothing, which is what a hung host looks like from the client side.
"""

import json

import pytest
from keri.core import scheming
from keri.db.basing import OobiRecord

from heti.anchored import produce
from heti.anchored.produce import errors

from .test_registries import SCHEMA_RAW
from .witnesses import CANNED, DROP, Relay

SCHEMA_SAID = scheming.Schemer(raw=SCHEMA_RAW).said

OTHER_RAW = scheming.Schemer(sed={
    "$id": "",
    "title": "Something else entirely",
    "description": "A second schema, so a listing has something to order.",
    "type": "object",
    "properties": {"a": {"type": "object", "properties": {"colour": {"type": "string"}}}},
}).raw
OTHER_SAID = scheming.Schemer(raw=OTHER_RAW).said

PLAIN_RAW = scheming.Schemer(sed={
    "$id": "",
    "title": "Not shaped like a credential at all",
    "type": "object",
    "properties": {"whatever": {"type": "string"}},
}).raw
PLAIN_SAID = scheming.Schemer(raw=PLAIN_RAW).said

A_SAID = "EBelQskn5B8W5CF6NeuDnyETFUCPcB4pHCL31SChQh9Z"
"""A well-formed SAID this lockbox will never hold bytes for."""


@pytest.fixture
def box(home, passcode, recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0, recovery=recovery) as opened:
        yield opened


@pytest.fixture
async def host():
    """One HTTP host that answers every path with whatever ``body`` holds."""
    relay = await Relay(target=0, mode=CANNED, body=SCHEMA_RAW).start()
    try:
        yield relay
    finally:
        await relay.stop()


@pytest.fixture
async def second():
    """A second host, for the case where one of two pointers is silent."""
    relay = await Relay(target=0, mode=CANNED, body=SCHEMA_RAW).start()
    try:
        yield relay
    finally:
        await relay.stop()


def _oobi(relay, said: str) -> str:
    """The data OOBI a schema is handed out under: the SAID, and nowhere else to look."""
    return f"{relay.url}oobi/{said}"


# --- S1: enumeration — what this lockbox knows about schemas, and how well ---


def test_a_lockbox_that_has_learned_nothing_lists_no_schemas(box):
    assert box.schemas() == ()


def test_a_learned_schema_is_listed_as_known_with_its_bytes_and_its_title(box):
    said = box.learn_schema(raw=SCHEMA_RAW)

    (entry,) = box.schemas()

    assert entry.said == said
    assert entry.known is True
    assert entry.raw == SCHEMA_RAW, "the bytes are reachable, so a caller can render them"
    assert entry.title == "What this suite issues about"
    assert entry.description is None, "this one declares none, and nothing is invented"
    assert entry.oobis == (), "learned from bytes, so nothing says where it lives"


def test_a_noted_schema_is_listed_as_pointed_at_and_carries_no_bytes(box, host):
    box.note_schema(said=A_SAID, oobi=_oobi(host, A_SAID))

    (entry,) = box.schemas()

    assert entry.said == A_SAID
    assert entry.known is False
    assert entry.raw is None
    assert entry.title is None and entry.description is None
    assert entry.attributes == ()
    assert entry.oobis == (_oobi(host, A_SAID),)


def test_an_oobi_on_record_that_names_no_schema_is_not_one(box, host):
    """The store heti keeps pointers in is keripy's own, and keripy's other use of it — an
    introduction to somebody's key state — names an AID and a role rather than a SAID. A record
    with no SAID in it is not a schema pointer, and is passed over rather than guessed about."""
    box._hby.db.oobis.pin(
        keys=("http://host:5642/oobi/EBelQskn5B8W5CF6NeuDnyETFUCPcB4pHCL31SChQh9Z/witness",),
        val=OobiRecord(cid="EBelQskn5B8W5CF6NeuDnyETFUCPcB4pHCL31SChQh9Z", role="witness"),
    )

    assert box.schemas() == ()


def test_schemas_come_back_in_one_stable_order(box, host):
    box.learn_schema(raw=SCHEMA_RAW)
    box.learn_schema(raw=OTHER_RAW)
    box.note_schema(said=A_SAID, oobi=_oobi(host, A_SAID))

    assert [entry.said for entry in box.schemas()] == sorted(
        [SCHEMA_SAID, OTHER_SAID, A_SAID]
    )
    assert box.schemas() == box.schemas(), "asking twice is asking the same question"


def test_a_schema_declares_the_fields_issuing_under_it_would_ask_for(box):
    """The attribute block's own names, minus the envelope keys every ACDC carries.

    What ``issue(attributes=...)`` takes is exactly this: the ``a`` section's fields with
    ``d``, ``u``, ``i`` and ``dt`` left out, because heti fills those itself.
    """
    box.learn_schema(raw=SCHEMA_RAW)

    (entry,) = box.schemas()

    assert entry.attributes == ("name",)


def test_a_schema_whose_attributes_are_one_of_several_shapes_reads_the_object_one(box):
    """An ACDC schema offers ``a`` compacted to a SAID *or* expanded as an object, and only
    the second says what the credential is about."""
    sed = json.loads(SCHEMA_RAW)
    sed["$id"] = ""
    sed["properties"]["a"] = {"oneOf": [
        {"description": "SAID of attributes block", "type": "string"},
        {"description": "Attributes block", "type": "object", "required": ["i"],
         "properties": {"d": {"type": "string"}, "i": {"type": "string"},
                        "dt": {"type": "string"}, "role": {"type": "string"},
                        "constraints": {"type": "object"}}},
    ]}
    box.learn_schema(raw=scheming.Schemer(sed=sed).raw)

    (entry,) = box.schemas()

    assert entry.attributes == ("role", "constraints")


def test_an_attribute_block_that_is_not_an_object_is_read_as_declaring_nothing(box):
    """JSON Schema lets a property be a bare boolean, so the shape is checked and not assumed —
    a listing must not raise at somebody who only asked what is here."""
    for block, expected in ((True, ()), ({"oneOf": [True, {"properties": {"colour": {}}}]},
                                         ("colour",))):
        sed = {"$id": "", "title": "Odd", "type": "object", "properties": {"a": block}}
        said = box.learn_schema(raw=scheming.Schemer(sed=sed).raw)

        assert box.schema(said=said).attributes == expected


def test_a_schema_that_is_not_shaped_like_a_credential_declares_no_fields(box):
    box.learn_schema(raw=PLAIN_RAW)

    (entry,) = box.schemas()

    assert entry.attributes == (), "no attribute block, so nothing to ask for"
    assert entry.known is True


# --- S2: one schema, by the SAID that names it ---


def test_schema_answers_for_one_this_lockbox_has_learned(box):
    said = box.learn_schema(raw=SCHEMA_RAW)
    box.learn_schema(raw=OTHER_RAW)

    entry = box.schema(said=said)

    assert (entry.said, entry.known, entry.raw) == (said, True, SCHEMA_RAW)


def test_schema_answers_for_one_this_lockbox_has_only_been_pointed_at(box, host):
    box.note_schema(said=A_SAID, oobi=_oobi(host, A_SAID))

    entry = box.schema(said=A_SAID)

    assert (entry.said, entry.known) == (A_SAID, False)


def test_schema_refuses_a_said_this_lockbox_knows_nothing_about(box, raises_code):
    with raises_code(errors.UNKNOWN_SCHEMA):
        box.schema(said=A_SAID)


def test_schema_is_named_by_a_said_and_nothing_else(box):
    with pytest.raises(TypeError):
        box.schema(said=b"EBel")


# --- S3: noting a pointer, which is not a fetch ---


async def test_noting_a_pointer_asks_the_host_nothing(box, host):
    box.note_schema(said=A_SAID, oobi=_oobi(host, A_SAID))

    assert host.served == 0, "fetching is a network act a caller chooses (@7xfg5kqq)"
    assert box.schemas()[0].known is False


def test_a_second_pointer_for_one_said_is_another_place_to_look(box, host, second):
    box.note_schema(said=A_SAID, oobi=_oobi(host, A_SAID))
    box.note_schema(said=A_SAID, oobi=_oobi(second, A_SAID))

    (entry,) = box.schemas()

    assert set(entry.oobis) == {_oobi(host, A_SAID), _oobi(second, A_SAID)}


def test_noting_the_same_pointer_twice_records_it_once(box, host):
    box.note_schema(said=A_SAID, oobi=_oobi(host, A_SAID))
    box.note_schema(said=A_SAID, oobi=_oobi(host, A_SAID))

    assert box.schemas()[0].oobis == (_oobi(host, A_SAID),)


def test_a_pointer_is_a_said_and_a_url(box):
    for said, oobi in ((b"EBel", "http://host/oobi/E"), (A_SAID, 5),
                       (A_SAID, "not a url at all")):
        with pytest.raises(TypeError):
            box.note_schema(said=said, oobi=oobi)


# --- S4: resolving a pointer, which is the only way to reach the known state ---


async def test_resolving_an_oobi_verifies_the_said_reproduces_and_stores_the_bytes(box, host):
    said = await box.resolve_schema(oobi=_oobi(host, SCHEMA_SAID))

    assert said == SCHEMA_SAID
    (entry,) = box.schemas()
    assert (entry.known, entry.raw) == (True, SCHEMA_RAW)
    assert entry.oobis == (_oobi(host, SCHEMA_SAID),), "where it came from is kept"


async def test_resolving_by_said_asks_the_pointer_this_lockbox_noted(box, host):
    box.note_schema(said=SCHEMA_SAID, oobi=_oobi(host, SCHEMA_SAID))

    assert await box.resolve_schema(said=SCHEMA_SAID) == SCHEMA_SAID
    assert box.schema(said=SCHEMA_SAID).known is True
    assert host.served == 1


async def test_a_body_that_does_not_address_itself_is_refused_and_nothing_is_stored(
        box, host, raises_code):
    host.body = b'{"type": "object"}'

    with raises_code(errors.MALFORMED_SCHEMA):
        await box.resolve_schema(oobi=_oobi(host, SCHEMA_SAID))

    assert box.schemas() == (), "refused before anything was written"


async def test_a_body_naming_a_different_schema_than_the_pointer_is_refused(box, host,
                                                                            raises_code):
    """Fail closed: the answer must be the schema that was asked for, not merely *a* schema."""
    box.note_schema(said=OTHER_SAID, oobi=_oobi(host, OTHER_SAID))

    with raises_code(errors.MISNAMED_SCHEMA):
        await box.resolve_schema(said=OTHER_SAID)

    assert box.schema(said=OTHER_SAID).known is False, "still only pointed at"
    assert [entry.said for entry in box.schemas()] == [OTHER_SAID], (
        "the schema it did serve is not learned either — nothing was asked for it"
    )


async def test_an_unanswered_schema_oobi_is_retryable_and_leaves_the_pointer_alone(
        box, host, raises_code):
    box.note_schema(said=SCHEMA_SAID, oobi=_oobi(host, SCHEMA_SAID))
    host.mode = DROP

    with raises_code(errors.OOBI_UNANSWERED) as caught:
        await box.resolve_schema(said=SCHEMA_SAID)

    assert caught.value.retryable is True
    assert box.schema(said=SCHEMA_SAID).known is False


async def test_resolving_by_said_tries_the_next_pointer_when_one_says_nothing(box, host,
                                                                              second):
    """Two places to look and one of them dark is the case a second pointer exists for.

    The dark one is chosen after the fact, from the order the lockbox itself reports, so the
    walk is proved to follow that order rather than to have got lucky with two live hosts.
    """
    box.note_schema(said=SCHEMA_SAID, oobi=_oobi(host, SCHEMA_SAID))
    box.note_schema(said=SCHEMA_SAID, oobi=_oobi(second, SCHEMA_SAID))
    hosts = {_oobi(relay, SCHEMA_SAID): relay for relay in (host, second)}
    asked_first, asked_next = (hosts[where] for where in box.schema(said=SCHEMA_SAID).oobis)
    asked_first.mode = DROP

    assert await box.resolve_schema(said=SCHEMA_SAID) == SCHEMA_SAID
    assert (asked_first.served, asked_next.served) == (1, 1)


async def test_resolving_a_schema_this_lockbox_already_knows_fetches_nothing(box, host):
    """Immutability, kept: a schema is learned once, so there is nothing to go and get."""
    box.learn_schema(raw=SCHEMA_RAW)
    box.note_schema(said=SCHEMA_SAID, oobi=_oobi(host, SCHEMA_SAID))

    assert await box.resolve_schema(said=SCHEMA_SAID) == SCHEMA_SAID
    assert host.served == 0


async def test_resolving_a_said_with_no_pointer_refuses(box, raises_code):
    with raises_code(errors.UNKNOWN_SCHEMA):
        await box.resolve_schema(said=A_SAID)


async def test_resolving_takes_exactly_one_of_a_said_or_an_oobi(box, host):
    for asked in ({}, dict(said=SCHEMA_SAID, oobi=_oobi(host, SCHEMA_SAID))):
        with pytest.raises(TypeError):
            await box.resolve_schema(**asked)


async def test_resolving_refuses_an_oobi_that_is_not_a_url(box):
    for oobi in (5, "not a url at all"):
        with pytest.raises(TypeError):
            await box.resolve_schema(oobi=oobi)


# --- S5: a closed lockbox answers nothing ---


async def test_a_closed_lockbox_refuses_every_schema_verb(home, passcode, raises_code, recovery):
    box = produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery)
    box.close()

    with raises_code(errors.LOCKBOX_CLOSED):
        box.schemas()
    with raises_code(errors.LOCKBOX_CLOSED):
        box.schema(said=A_SAID)
    with raises_code(errors.LOCKBOX_CLOSED):
        box.note_schema(said=A_SAID, oobi="http://host/oobi/E")
    with raises_code(errors.LOCKBOX_CLOSED):
        await box.resolve_schema(said=A_SAID)


# --- tick 6cbj: one door per kind of OOBI, and a misdirected one named (@9kvpvtr5) ---


@pytest.mark.parametrize("verb", ["add_other", "learn_witness"])
async def test_a_schemas_oobi_handed_to_the_identifier_door_is_named_as_one(
        box, host, raises_code, verb):
    """A role-less /oobi/<x> is keripy's server form for an identifier and its client form for a
    document. heti takes the first; when what comes back is a schema whose SAID is the segment
    the path named, it is certainly the second, and the refusal says so outright."""
    with raises_code(errors.DATA_OOBI) as caught:
        await getattr(box, verb)(oobi=_oobi(host, SCHEMA_SAID))
    assert SCHEMA_SAID in caught.value.detail
    assert box.schemas() == (), "naming it is not learning it"


async def test_a_role_less_oobi_that_establishes_nothing_says_it_may_name_a_document(
        box, host, raises_code):
    host.body = b"nothing anybody signed"
    with raises_code(errors.ROLELESS_OOBI_EMPTY) as caught:
        await box.add_other(oobi=_oobi(host, SCHEMA_SAID))
    assert caught.value.retryable, "an identifier not yet fully witnessed also establishes nothing"


async def test_an_oobi_with_a_role_that_establishes_nothing_is_still_a_missing_kel(
        box, host, raises_code):
    """The role says whose key state this is by every reading, so no document is suspected."""
    with raises_code(errors.MISSING_KEL):
        await box.add_other(oobi=f"{_oobi(host, SCHEMA_SAID)}/witness")


async def test_an_identifiers_oobi_handed_to_the_schema_door_is_refused_before_any_fetch(
        box, host, raises_code):
    with raises_code(errors.IDENTIFIER_OOBI) as caught:
        await box.resolve_schema(oobi=f"{_oobi(host, SCHEMA_SAID)}/witness/BWit")
    assert "add_other" in caught.value.hint
    assert host.served == 0


async def test_a_schema_under_another_segment_is_not_called_a_data_oobi(box, host, raises_code):
    """Outright only when the SAID matches the segment; a schema served under some other name
    is a host misbehaving, not proof the URL named a document."""
    with raises_code(errors.ROLELESS_OOBI_EMPTY):
        await box.add_other(oobi=_oobi(host, OTHER_SAID))


async def test_a_role_less_oobi_that_establishes_an_identifier_without_endpoints_is_no_endpoint(
        box, host, raises_code, tmp_path, passcode, recovery):
    """Copilot on #26: a missing endpoint is not a missing identifier. When the answer DID
    establish the AID the path named, the document fallback does not apply."""
    with produce.Lockbox.create(path=str(tmp_path / "elsewhere"), passcode=passcode,
                                timeout=8.0, recovery=recovery) as elsewhere:
        stranger = await elsewhere.mint(witnesses=(), toad=0)
        host.body = stranger.kel()
        with raises_code(errors.NO_ENDPOINT):
            await box.learn_witness(oobi=_oobi(host, stranger.aid))
