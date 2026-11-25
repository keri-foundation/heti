"""What imbu reached past heti's surface for, now public (@4z85jxhl).

imbu imported ``verifying._acdc``, ``registries.committed_state`` and ``registries.ISSUED``,
``FAR_LIMIT``, ``FAR_BYTES_LIMIT`` and ``observed.RegistrySource`` by their private homes. These
rows pin the public form each took: reachable from ``heti.anchored.produce``, keyword-only, and
trading only plain data, so the boundary tests' sweep (@y3f6nk) holds them like everything else.
"""

import inspect
import json

import fiki
import pytest
from keri.core import serdering

from heti.anchored import produce
from heti.anchored.produce import errors, verifying

from .test_registries import ATTRS, SCHEMA_RAW

NONE = dict(witnesses=(), toad=0)


def _registry(issuer, issuance):
    """The handle on the registry ``issuance`` incepted, one per credential (tick 7vhf)."""
    return next(one for one in issuer.registries() if one.regid == issuance.regid)


@pytest.fixture
async def issued(home, passcode, recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0, recovery=recovery) as box:
        issuer = await box.mint(**NONE)
        schema = box.learn_schema(raw=SCHEMA_RAW)
        issuance = await issuer.issue(schema=schema, attributes=ATTRS)
        registry = _registry(issuer, issuance)
        yield box, issuer, registry, issuance, schema


@pytest.mark.parametrize("name", ["read_acdc", "FAR_LIMIT", "FAR_BYTES_LIMIT",
                                  "RegistrySource", "ObservedTel"])
def test_each_name_imbu_needs_is_published_from_the_produce_package(name):
    assert name in produce.__all__
    assert getattr(produce, name) is not None


def test_the_far_bounds_are_the_ones_verify_enforces():
    assert produce.FAR_LIMIT is verifying.FAR_LIMIT
    assert produce.FAR_BYTES_LIMIT is verifying.FAR_BYTES_LIMIT


# --- read_acdc: the parser, handing back the body rather than a keripy Serder ---

async def test_read_acdc_hands_back_the_credential_body_as_plain_data(issued):
    _, issuer, registry, issuance, schema = issued
    body = produce.read_acdc(raw=issuance.acdc)
    assert type(body) is dict
    assert body["d"] == issuance.said
    assert body["i"] == issuer.aid
    assert body["s"] == schema
    assert body["rd"] == registry.regid
    assert {key: body["a"][key] for key in ATTRS} == ATTRS


async def test_read_acdc_takes_a_bare_acdc_as_well_as_a_genus_pinned_one(issued):
    _, _, _, issuance, _ = issued
    bare = issuance.acdc[len(verifying._GENUS):]
    assert produce.read_acdc(raw=bare) == produce.read_acdc(raw=issuance.acdc)


async def test_read_acdc_hands_back_a_copy_a_caller_may_change(issued):
    _, _, _, issuance, _ = issued
    first = produce.read_acdc(raw=issuance.acdc)
    first["a"]["mutated"] = True
    assert "mutated" not in produce.read_acdc(raw=issuance.acdc)["a"]


async def test_read_acdc_refuses_trailing_bytes(issued, raises_code):
    _, _, _, issuance, _ = issued
    with raises_code(errors.NOT_AN_ACDC):
        produce.read_acdc(raw=issuance.acdc + b"{}")


def test_read_acdc_refuses_bytes_over_the_bound_before_parsing_them(raises_code):
    with raises_code(errors.ACDC_OVERSIZE):
        produce.read_acdc(raw=b"x" * (verifying.ACDC_BYTES_LIMIT + 1))


async def test_read_acdc_refuses_a_schema_that_is_not_named_by_said(issued, raises_code):
    _, _, _, issuance, _ = issued
    body = produce.read_acdc(raw=issuance.acdc)
    body["s"] = "garbage"
    renamed = serdering.SerderACDC(sad=body, makify=True)
    with raises_code(errors.NOT_AN_ACDC):
        produce.read_acdc(raw=renamed.raw)


def test_read_acdc_refuses_what_is_not_an_acdc(raises_code):
    with raises_code(errors.NOT_AN_ACDC):
        produce.read_acdc(raw=json.dumps({"v": "nonsense"}).encode())


@pytest.mark.parametrize("raw", ["{}", None, 7])
def test_read_acdc_takes_only_bytes(raw):
    with pytest.raises(TypeError):
        produce.read_acdc(raw=raw)


async def test_read_acdc_takes_a_bytearray_as_bytes(issued):
    _, _, _, issuance, _ = issued
    assert produce.read_acdc(raw=bytearray(issuance.acdc)) == produce.read_acdc(raw=issuance.acdc)


class _Understated(bytearray):
    """Bytes that lie about their size."""

    def __len__(self):
        return 0

    def __bytes__(self):
        return b"{}"


def test_read_acdc_measures_the_real_buffer_not_what_it_claims(raises_code):
    with raises_code(errors.ACDC_OVERSIZE):
        produce.read_acdc(raw=_Understated(b"x" * (verifying.ACDC_BYTES_LIMIT + 1)))


async def test_read_acdc_parses_the_buffer_not_what_bytes_of_it_returns(issued):
    _, _, _, issuance, _ = issued
    assert produce.read_acdc(raw=_Understated(issuance.acdc))["d"] == issuance.said


def test_read_acdc_is_keyword_only():
    with pytest.raises(TypeError):
        produce.read_acdc(b"{}")


# --- Registry.state: one credential's state, read through the registry's salt ---

async def test_a_registry_answers_issued_for_what_it_issued(issued):
    _, _, registry, issuance, _ = issued
    assert registry.state(said=issuance.said) == produce.Registry.ISSUED == "issued"


async def test_a_registry_answers_revoked_once_it_revokes(issued):
    _, issuer, registry, issuance, _ = issued
    await issuer.revoke(said=issuance.said)
    assert registry.state(said=issuance.said) == produce.Registry.REVOKED == "revoked"


async def test_a_registry_answers_none_for_a_credential_its_chain_never_names(issued):
    _, _, registry, _, _ = issued
    assert registry.state(said="E" + "A" * 43) is None


async def test_each_registry_answers_for_its_own_credential_and_no_other(issued):
    _, issuer, first_registry, first, schema = issued
    second = await issuer.issue(schema=schema, attributes={**ATTRS, "name": "Frotz"})
    second_registry = _registry(issuer, second)
    assert second_registry.regid != first_registry.regid
    await issuer.revoke(said=first.said)
    assert first_registry.state(said=first.said) == produce.Registry.REVOKED
    assert second_registry.state(said=second.said) == produce.Registry.ISSUED
    assert first_registry.state(said=second.said) is None
    assert second_registry.state(said=first.said) is None


async def test_a_registry_state_read_after_close_says_the_lockbox_is_closed(issued, raises_code):
    box, _, registry, issuance, _ = issued
    box.close()
    with raises_code(errors.LOCKBOX_CLOSED):
        registry.state(said=issuance.said)


@pytest.mark.parametrize("said", [None, 7, b"E" + b"A" * 43])
async def test_registry_state_takes_a_said_only_as_a_str(issued, said):
    _, _, registry, _, _ = issued
    with pytest.raises(TypeError):
        registry.state(said=said)


def test_registry_state_is_keyword_only():
    signature = inspect.signature(produce.Registry.state)
    assert all(parameter.kind is inspect.Parameter.KEYWORD_ONLY
               for name, parameter in signature.parameters.items() if name != "self")


# --- RegistrySource: keyword-only, and a coded refusal for a non-local Observer ---

def test_a_registry_source_is_built_by_keyword():
    aid = fiki.Key.generate().aid
    source = produce.RegistrySource(url="http://127.0.0.1:9/", aid=aid)
    assert (source.url, source.aid) == ("http://127.0.0.1:9", aid)
    with pytest.raises(TypeError):
        produce.RegistrySource("http://127.0.0.1:9", aid=aid)


@pytest.mark.parametrize("url", ["https://observer.example", "ftp://127.0.0.1:1",
                                 "http://10.0.0.1:1", "http://[::1"])
def test_a_registry_source_refuses_an_observer_off_loopback_by_code(url, raises_code):
    with raises_code(errors.OBSERVER_NOT_LOCAL):
        produce.RegistrySource(url=url, aid=fiki.Key.generate().aid)


def test_a_registry_source_reads_by_keyword():
    signature = inspect.signature(produce.RegistrySource.read)
    assert all(parameter.kind is inspect.Parameter.KEYWORD_ONLY
               for name, parameter in signature.parameters.items() if name != "self")
