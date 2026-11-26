"""What a caller hands an issue verb is bounded before anything builds from it (@48xdg2s2, tick 6hq6).

Every verb that builds a credential from caller content — ``OwnFacet.issue``, ``issue_direct``,
``issue_signed``, a group's ``propose_issuance`` — used to materialize ``attributes``,
``aggregate``, ``edge`` and ``rules`` and walk them through the fork's builders and the schema
validator with no count on items, nesting or size. They are called by a key-holding local caller,
and they are a boundary anyway: attributes routinely originate in application input the caller
hands straight through.

One door measures all of a call's content against one budget, first, and refuses with one code.
The mechanism rows run against the door itself; the verb rows show each verb reaches it before it
touches anything, and ``tests/test_input_doors.py`` keeps that set of verbs complete.
"""

import pytest

from heti.anchored import produce
from heti.anchored.produce import errors, grouping, registries, schemas, verifying
from heti.anchored.produce.registries import _bounded_issuance

NONE = dict(witnesses=(), toad=0)

REALISTIC = {
    "d": "", "i": "E" + "A" * 43, "dt": "2026-10-14T00:00:00+00:00",
    "givenName": "Ada", "familyName": "Lovelace", "birthDate": "1815-12-10",
    "residence": {"street": "12 St James's Square", "city": "London", "country": "GB",
                  "postal": {"code": "SW1Y 4JH", "verified": True}},
    "facialImageProof": "E" + "B" * 43,
    "roles": [{"name": "analyst", "since": 1843, "scope": ["engines", "notes"]}] * 20,
}
"""A credential's attribute block of the ordinary kind: a few KB, nested three or four deep."""


def _nested(depth: int):
    """A mapping ``depth`` containers deep, the top-level section counting as the first."""
    value: dict = {}
    for _ in range(depth - 1):
        value = {"x": value}
    return value


# --- the shipped bounds ---------------------------------------------------------------------


def test_the_size_bound_is_what_hetis_own_verifier_will_read():
    """No point building a credential larger than heti's verifier accepts (@48xdg2s2)."""
    assert registries.ISSUANCE_BYTES_LIMIT == verifying.ACDC_BYTES_LIMIT


def test_the_bounds_leave_a_real_credential_far_inside_them():
    assert registries.ISSUANCE_DEPTH_LIMIT >= 4 * schemas.DEPTH
    assert registries.ISSUANCE_ITEMS_LIMIT >= 8192
    _bounded_issuance(attributes=REALISTIC, edge={"identity": {"n": "E" + "A" * 43}},
                      rules={"usage": "Do as thou wilt."}, issuee="E" + "C" * 43,
                      schema="E" + "D" * 43, nonce=None)


def test_nothing_to_measure_is_accepted():
    _bounded_issuance(attributes=None, aggregate=None, edge=None, rules=None, issuee=None,
                      schema=None, nonce=None)
    _bounded_issuance()


# --- size -----------------------------------------------------------------------------------


def test_content_past_the_size_bound_is_refused(raises_code):
    with raises_code(errors.ISSUANCE_OVERSIZE) as caught:
        _bounded_issuance(attributes={"photo": "x" * (registries.ISSUANCE_BYTES_LIMIT + 1)})
    section, measure, limit = caught.value.code_args
    assert (section, limit) == ("attributes", registries.ISSUANCE_BYTES_LIMIT)
    assert "bytes" in measure


def test_content_at_the_size_bound_is_accepted(monkeypatch):
    monkeypatch.setattr(registries, "ISSUANCE_BYTES_LIMIT", 100)
    # One item; the key costs one byte and the value ninety-nine.
    _bounded_issuance(attributes={"k": "v" * 99})


def test_one_byte_past_a_small_bound_is_refused(monkeypatch, raises_code):
    monkeypatch.setattr(registries, "ISSUANCE_BYTES_LIMIT", 100)
    with raises_code(errors.ISSUANCE_OVERSIZE):
        _bounded_issuance(attributes={"k": "v" * 100})


def test_size_counts_encoded_bytes_not_code_points(monkeypatch, raises_code):
    """Thirty three-byte characters are ninety bytes, and the ACDC carries bytes."""
    monkeypatch.setattr(registries, "ISSUANCE_BYTES_LIMIT", 60)
    with raises_code(errors.ISSUANCE_OVERSIZE):
        _bounded_issuance(attributes={"k": "€" * 30})


def test_a_lone_surrogate_is_measured_rather_than_crashing_the_door():
    """The door must be total: ``str.encode`` refuses a lone surrogate by default."""
    _bounded_issuance(attributes={"k": "\ud800"})


def test_the_budget_is_shared_across_every_section_of_one_issuance(monkeypatch, raises_code):
    """They all land in one ACDC, so a per-section budget would let each carry the whole."""
    monkeypatch.setattr(registries, "ISSUANCE_BYTES_LIMIT", 100)
    half = {"k": "v" * 59}
    _bounded_issuance(attributes=half)
    _bounded_issuance(edge=half)
    with raises_code(errors.ISSUANCE_OVERSIZE) as caught:
        _bounded_issuance(attributes=half, edge=half)
    assert "edge" in str(caught.value)


@pytest.mark.parametrize("section", ["schema", "issuee", "nonce", "rules"])
def test_a_bare_string_input_counts_toward_the_budget(section, raises_code):
    with raises_code(errors.ISSUANCE_OVERSIZE):
        _bounded_issuance(**{section: "E" * (registries.ISSUANCE_BYTES_LIMIT + 1)})


def test_bytes_and_huge_integers_count_toward_the_budget(monkeypatch, raises_code):
    monkeypatch.setattr(registries, "ISSUANCE_BYTES_LIMIT", 100)
    with raises_code(errors.ISSUANCE_OVERSIZE):
        _bounded_issuance(attributes={"k": b"x" * 200})
    with raises_code(errors.ISSUANCE_OVERSIZE):
        _bounded_issuance(attributes={"k": bytearray(200)})
    with raises_code(errors.ISSUANCE_OVERSIZE):
        _bounded_issuance(attributes={"k": 10 ** 400})
    _bounded_issuance(attributes={"k": 10 ** 20, "b": True, "f": 1.5, "n": None})


def test_a_value_the_door_cannot_size_is_left_to_the_shape_checks_downstream():
    """Not descended and not refused here: the later checks own the shape (a set is not JSON)."""
    _bounded_issuance(attributes={"k": object()}, aggregate=(block for block in ()))


# --- depth ----------------------------------------------------------------------------------


def test_nesting_at_the_depth_bound_is_accepted():
    _bounded_issuance(attributes=_nested(registries.ISSUANCE_DEPTH_LIMIT))


def test_nesting_past_the_depth_bound_is_refused(raises_code):
    with raises_code(errors.ISSUANCE_OVERSIZE) as caught:
        _bounded_issuance(attributes=_nested(registries.ISSUANCE_DEPTH_LIMIT + 1))
    assert "nesting" in str(caught.value)


def test_a_self_containing_structure_stops_at_the_depth_bound_rather_than_looping(raises_code):
    loop: list = []
    loop.append(loop)
    with raises_code(errors.ISSUANCE_OVERSIZE):
        _bounded_issuance(aggregate=loop)


def test_depth_counts_through_sequences_as_well_as_mappings(raises_code):
    value: list = []
    for _ in range(registries.ISSUANCE_DEPTH_LIMIT):
        value = [value]
    with raises_code(errors.ISSUANCE_OVERSIZE):
        _bounded_issuance(aggregate=value)


# --- items ----------------------------------------------------------------------------------


def test_items_at_the_bound_are_accepted(monkeypatch):
    monkeypatch.setattr(registries, "ISSUANCE_ITEMS_LIMIT", 10)
    _bounded_issuance(aggregate=[{"a": 1}] * 5)  # five elements, five entries


def test_items_past_the_bound_are_refused(monkeypatch, raises_code):
    monkeypatch.setattr(registries, "ISSUANCE_ITEMS_LIMIT", 10)
    with raises_code(errors.ISSUANCE_OVERSIZE) as caught:
        _bounded_issuance(aggregate=[{"a": 1}] * 5 + [{}])
    assert "items" in str(caught.value)


def test_an_enormous_sequence_is_refused_without_being_walked(raises_code):
    """``len()`` before iteration: a range of a trillion would otherwise be walked to the end."""
    with raises_code(errors.ISSUANCE_OVERSIZE):
        _bounded_issuance(aggregate=range(10 ** 12))
    with raises_code(errors.ISSUANCE_OVERSIZE):
        _bounded_issuance(attributes={str(n): None for n in range(
            registries.ISSUANCE_ITEMS_LIMIT + 1)})


# --- the refusal ----------------------------------------------------------------------------


def test_the_refusal_is_permanent_and_never_echoes_the_content(raises_code):
    secret = "personal-detail-" * 20000
    with raises_code(errors.ISSUANCE_OVERSIZE) as caught:
        _bounded_issuance(attributes={"note": secret})
    assert caught.value.retryable is False
    assert "personal-detail" not in str(caught.value)
    assert str(registries.ISSUANCE_BYTES_LIMIT) in str(caught.value)


# --- every verb reaches the door before it touches anything -----------------------------------


@pytest.fixture
def box(home, passcode, recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0,
                                recovery=recovery) as opened:
        yield opened


@pytest.fixture
async def issuer(box):
    return await box.mint(**NONE)


HUGE = {"photo": "x" * (registries.ISSUANCE_BYTES_LIMIT + 1)}
DEEP = _nested(registries.ISSUANCE_DEPTH_LIMIT + 1)


@pytest.mark.parametrize("content", [dict(attributes=HUGE), dict(aggregate=[HUGE]),
                                     dict(aggregate=[DEEP]), dict(attributes={}, edge=HUGE),
                                     dict(attributes={}, edge={"x": DEEP}),
                                     dict(attributes={}, rules=HUGE)])
async def test_own_facet_issue_refuses_before_anything_is_written(issuer, content, raises_code):
    """The schema is not even learned: the door runs before the lookup that would refuse it, and
    before the registry this credential would get of its own is incepted (@8phxpyt7)."""
    sn = issuer.key_state.sn
    with raises_code(errors.ISSUANCE_OVERSIZE):
        await issuer.issue(schema="E" + "Z" * 43, **content)
    assert issuer.key_state.sn == sn
    assert issuer.credentials(role="issued") == ()


async def test_issue_direct_refuses_before_anything_is_written(issuer, raises_code):
    sn = issuer.key_state.sn
    with raises_code(errors.ISSUANCE_OVERSIZE):
        await issuer.issue_direct(schema="E" + "Z" * 43, attributes=HUGE)
    with raises_code(errors.ISSUANCE_OVERSIZE):
        await issuer.issue_direct(schema="E" + "Z" * 43, attributes={}, rules=DEEP)
    assert issuer.key_state.sn == sn


async def test_issue_signed_refuses_before_anything_is_built(issuer, raises_code):
    with raises_code(errors.ISSUANCE_OVERSIZE):
        issuer.issue_signed(schema="E" + "Z" * 43, issuee="E" + "C" * 43, attributes=HUGE,
                            nonce="unused")


async def test_propose_issuance_refuses_before_anything_else_is_judged(issuer, raises_code):
    """Even ahead of refusing a facet that is not a group, which is a fact about the caller and
    not about the content. Reached at the door every group's ``propose_issuance`` hands to."""
    with raises_code(errors.ISSUANCE_OVERSIZE):
        grouping.propose_issuance(facet=issuer, schema="E" + "Z" * 43, attributes=HUGE,
                                   issuee=None, rules=None, compact_rules=False, stamp=None)
    assert issuer.credentials(role="issued") == ()


# --- the hostile pass on #53 ---

async def test_content_json_expands_past_the_bound_is_refused_once_built(issuer, raises_code):
    """The door counts UTF-8 bytes, and JSON writes a NUL as six. Whatever the estimate, the built
    credential is held to the bound heti's own reader applies, before anything anchors."""
    from . import issuing
    from .test_registries import SCHEMA_RAW

    sn = issuer.key_state.sn
    schema = issuer._lockbox.learn_schema(raw=issuing.direct(SCHEMA_RAW))
    with raises_code(errors.ISSUANCE_OVERSIZE) as caught:
        await issuer.issue_direct(schema=schema, attributes={"name": "\0" * 50000})
    assert "built credential" in str(caught.value)
    assert issuer.key_state.sn == sn


def test_the_built_credential_is_held_to_the_readers_bound():
    assert registries.ISSUANCE_BYTES_LIMIT == verifying.ACDC_BYTES_LIMIT


async def test_a_group_proposals_timestamp_is_bounded_too(issuer, raises_code):
    with raises_code(errors.ISSUANCE_OVERSIZE) as caught:
        grouping.propose_issuance(facet=issuer, schema="E" + "Z" * 43, attributes={},
                                  issuee=None, rules=None, compact_rules=False,
                                  stamp="2026-11-25T00:00:00." + "0" * 300000 + "+00:00")
    assert "stamp" in str(caught.value)


def test_a_sequence_too_long_to_measure_is_refused_by_name(raises_code):
    with raises_code(errors.ISSUANCE_OVERSIZE):
        _bounded_issuance(aggregate=range(10**100))


def test_a_number_python_cannot_write_out_is_refused_by_name(raises_code):
    with raises_code(errors.ISSUANCE_OVERSIZE) as caught:
        _bounded_issuance(attributes={"n": 10**5000})
    assert "digits" in str(caught.value)


# --- Copilot on #53 ---

def test_the_bound_is_on_the_pinned_bytes_the_reader_measures(raises_code):
    """Every issuance is returned genus-pinned, and the reader bounds those bytes, so a body
    within a pin's width of the bound would be issued and then refused."""
    from types import SimpleNamespace

    pin = len(registries._pinned(b""))
    registries._demand_built(SimpleNamespace(raw=b"x" * (registries.ISSUANCE_BYTES_LIMIT - pin)))
    with raises_code(errors.ISSUANCE_OVERSIZE):
        registries._demand_built(
            SimpleNamespace(raw=b"x" * (registries.ISSUANCE_BYTES_LIMIT - pin + 1)))


@pytest.mark.parametrize("verb", ["issue", "issue_direct"])
async def test_the_public_issue_verbs_bound_content_before_touching_the_lockbox(issuer, verb,
                                                                               raises_code):
    """The door runs first, ahead of opening the lockbox, so a closed lockbox does not hide an
    oversized issuance behind a different refusal."""
    issuer._lockbox.close()
    with raises_code(errors.ISSUANCE_OVERSIZE):
        await getattr(issuer, verb)(schema="E" + "Z" * 43, attributes=HUGE)
